using System;
using System.Diagnostics;
using System.Threading;

namespace ConfuserNext.Runtime {
	// Detects dynamic-analysis environments and bails out via Environment.FailFast.
	//
	// Three layers, selected by the protection:
	//   * Environment  - a profiler / diagnostics host is attached (always on). Instrumented
	//                     runtimes and many dynamic-analysis tools attach through the profiling
	//                     API, which is driven by these environment variables.
	//   * Timing       - a tight compute loop runs orders of magnitude slower under an emulator
	//                     or instruction-level tracer than on real hardware (always on). The
	//                     threshold is deliberately generous so an ordinarily busy/throttled CPU
	//                     does not trip it; only the ~100x+ slowdown of emulation does.
	//   * VM artifacts - known virtualisation / sandbox / analysis-tool fingerprints (opt-in via
	//                     Mutation.KeyI0, because lots of legitimate software runs in real VMs and
	//                     containers; off by default to avoid false positives).
	//
	// Like the other runtime helpers this is never executed in place: its IL is cloned into the
	// protected module. Environment-variable names are built one char at a time (individual stelem
	// assignments) rather than as ldstr literals or C# array initializers, so no exact-match string
	// is left in metadata for a signature-matching unpacker, and no <PrivateImplementationDetails>
	// RVA reference is produced that would fail to resolve after cloning.
	internal static class AntiAnalysis {
		// Replaced at protect time by MutationHelper.InjectKey (id 0): bit 0 => also scan for
		// VM / sandbox / analysis-tool artifacts.
		static int Flags() {
			return Mutation.KeyI0;
		}

		static void Initialize() {
			bool scanVm = (Flags() & 1) != 0;

			if (RunChecks(scanVm))
				Environment.FailFast(null);

			var thread = new Thread(Worker);
			thread.IsBackground = true;
			thread.Start(scanVm);
		}

		static void Worker(object arg) {
			bool scanVm = arg is bool && (bool)arg;
			while (true) {
				if (RunChecks(scanVm))
					Environment.FailFast(null);
				Thread.Sleep(2000);
			}
		}

		static bool RunChecks(bool scanVm) {
			if (DetectProfiler())
				return true;
			if (DetectTiming())
				return true;
			if (scanVm && DetectVm())
				return true;
			return false;
		}

		// --- Environment / profiler ------------------------------------------------------------

		static bool DetectProfiler() {
			// COR_ENABLE_PROFILING / CORECLR_ENABLE_PROFILING == "1" with a COR_PROFILER CLSID set
			// is how the CLR loads a profiler; instrumentation and tracing tools ride this.
			if (IsEnvOne(BuildCorEnableProfiling()) && IsEnvSet(BuildCorProfiler()))
				return true;
			if (IsEnvOne(BuildCoreclrEnableProfiling()) && IsEnvSet(BuildCoreclrProfiler()))
				return true;
			return false;
		}

		static bool IsEnvSet(string name) {
			try {
				return Environment.GetEnvironmentVariable(name) != null;
			}
			catch {
				return false;
			}
		}

		static bool IsEnvOne(string name) {
			try {
				return "1".Equals(Environment.GetEnvironmentVariable(name));
			}
			catch {
				return false;
			}
		}

		static string BuildCorProfiler() {
			var c = new char[12];
			c[0] = 'C'; c[1] = 'O'; c[2] = 'R'; c[3] = '_'; c[4] = 'P';
			c[5] = 'R'; c[6] = 'O'; c[7] = 'F'; c[8] = 'I'; c[9] = 'L';
			c[10] = 'E'; c[11] = 'R';
			return new string(c);
		}

		static string BuildCorEnableProfiling() {
			var c = new char[20];
			c[0] = 'C'; c[1] = 'O'; c[2] = 'R'; c[3] = '_'; c[4] = 'E';
			c[5] = 'N'; c[6] = 'A'; c[7] = 'B'; c[8] = 'L'; c[9] = 'E';
			c[10] = '_'; c[11] = 'P'; c[12] = 'R'; c[13] = 'O'; c[14] = 'F';
			c[15] = 'I'; c[16] = 'L'; c[17] = 'I'; c[18] = 'N'; c[19] = 'G';
			return new string(c);
		}

		static string BuildCoreclrProfiler() {
			var c = new char[16];
			c[0] = 'C'; c[1] = 'O'; c[2] = 'R'; c[3] = 'E'; c[4] = 'C';
			c[5] = 'L'; c[6] = 'R'; c[7] = '_'; c[8] = 'P'; c[9] = 'R';
			c[10] = 'O'; c[11] = 'F'; c[12] = 'I'; c[13] = 'L'; c[14] = 'E';
			c[15] = 'R';
			return new string(c);
		}

		static string BuildCoreclrEnableProfiling() {
			var c = new char[24];
			c[0] = 'C'; c[1] = 'O'; c[2] = 'R'; c[3] = 'E'; c[4] = 'C';
			c[5] = 'L'; c[6] = 'R'; c[7] = '_'; c[8] = 'E'; c[9] = 'N';
			c[10] = 'A'; c[11] = 'B'; c[12] = 'L'; c[13] = 'E'; c[14] = '_';
			c[15] = 'P'; c[16] = 'R'; c[17] = 'O'; c[18] = 'F'; c[19] = 'I';
			c[20] = 'L'; c[21] = 'I'; c[22] = 'N'; c[23] = 'G';
			return new string(c);
		}

		// --- Timing ----------------------------------------------------------------------------

		static bool DetectTiming() {
			try {
				var sw = Stopwatch.StartNew();
				// Data-dependent loop so the JIT cannot fold it away. ~tens of ms on real hardware.
				ulong acc = 0x9E3779B97F4A7C15UL;
				for (int i = 0; i < 20000000; i++) {
					acc ^= (ulong)i;
					acc *= 0xD1B54A32D192ED03UL;
					acc = (acc << 7) | (acc >> 57);
				}
				sw.Stop();
				// Keep the result observable so the loop is not dead-code-eliminated.
				if (acc == 0)
					return false;
				// A full-system emulator / single-step tracer is ~100x+ slower; 3s is far above any
				// realistic real-hardware time for this loop, so busy CPUs do not trip it.
				return sw.ElapsedMilliseconds > 3000;
			}
			catch {
				return false;
			}
		}

		// --- VM / sandbox / analysis-tool artifacts (opt-in) -----------------------------------

		static bool DetectVm() {
			try {
				if (Environment.ProcessorCount < 2)
					return true;
			}
			catch { }

			if (HasAnalysisProcess())
				return true;
			if (HasVirtualMac())
				return true;
			return false;
		}

		static bool HasAnalysisProcess() {
			try {
				// String-array initializers compile to ldstr+stelem (not InitializeArray), so they
				// clone safely; enable Constants protection as well to encrypt these literals.
				string[] names = {
					"vboxservice", "vboxtray", "vmtoolsd", "vmwaretray", "vmwareuser",
					"vgauthservice", "vmacthlp", "xenservice", "qemu-ga", "prl_tools",
					"wireshark", "procmon", "procmon64", "procexp", "procexp64",
					"x64dbg", "x32dbg", "ollydbg", "ida", "ida64", "idag", "idaq",
					"dnspy", "ilspy", "fiddler", "dumpcap"
				};
				Process[] procs = Process.GetProcesses();
				for (int i = 0; i < procs.Length; i++) {
					string pn;
					try {
						pn = procs[i].ProcessName;
					}
					catch {
						continue;
					}
					if (pn == null)
						continue;
					pn = pn.ToLowerInvariant();
					for (int j = 0; j < names.Length; j++)
						if (pn == names[j])
							return true;
				}
			}
			catch { }
			return false;
		}

		static bool HasVirtualMac() {
			try {
				System.Net.NetworkInformation.NetworkInterface[] nics =
					System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
				for (int i = 0; i < nics.Length; i++) {
					byte[] mac;
					try {
						mac = nics[i].GetPhysicalAddress().GetAddressBytes();
					}
					catch {
						continue;
					}
					if (mac == null || mac.Length < 3)
						continue;
					int b0 = mac[0], b1 = mac[1], b2 = mac[2];
					// Integer compares (no byte[] data initializer) against known hypervisor OUIs.
					if (IsOui(b0, b1, b2, 0x00, 0x05, 0x69)) return true; // VMware
					if (IsOui(b0, b1, b2, 0x00, 0x0C, 0x29)) return true; // VMware
					if (IsOui(b0, b1, b2, 0x00, 0x1C, 0x14)) return true; // VMware
					if (IsOui(b0, b1, b2, 0x00, 0x50, 0x56)) return true; // VMware
					if (IsOui(b0, b1, b2, 0x08, 0x00, 0x27)) return true; // VirtualBox
					if (IsOui(b0, b1, b2, 0x00, 0x15, 0x5D)) return true; // Hyper-V
					if (IsOui(b0, b1, b2, 0x00, 0x16, 0x3E)) return true; // Xen
					if (IsOui(b0, b1, b2, 0x00, 0x1C, 0x42)) return true; // Parallels
				}
			}
			catch { }
			return false;
		}

		static bool IsOui(int b0, int b1, int b2, int o0, int o1, int o2) {
			return b0 == o0 && b1 == o1 && b2 == o2;
		}
	}
}

using System;
using System.Text;

namespace ConfuserNext.Runtime {
	// Computes a stable 32-bit fingerprint of the current machine, used to node-lock encrypted
	// constants: the decryption key is only correct on a machine whose fingerprint matches the one
	// baked in at protect time. Running the protected code in a different sandbox/VM/machine (as a
	// dynamic-analysis trace would) reconstructs the wrong key, so the constants decrypt to garbage
	// and the module faults rather than revealing anything.
	//
	// This is injected into the protected module, so it must stay BCL-only and avoid byte[] data
	// initializers (which compile to a <PrivateImplementationDetails> RVA reference that does not
	// resolve after cloning). The algorithm is duplicated, char-for-char identical, in
	// ConfuserNext.Core.Helpers.MachineFingerprint so the build side can compute the expected value;
	// the two MUST stay in sync.
	internal static class MachineBinding {
		internal static uint Fingerprint() {
			var sb = new StringBuilder();
			try {
				sb.Append(Environment.MachineName);
			}
			catch { }
			sb.Append('|');
			try {
				sb.Append(Environment.ProcessorCount);
			}
			catch { }
			sb.Append('|');
			try {
				sb.Append((int)Environment.OSVersion.Platform);
			}
			catch { }
			sb.Append('|');
			sb.Append(MacString());
			return Fnv1a32(sb.ToString());
		}

		static string MacString() {
			try {
				System.Net.NetworkInformation.NetworkInterface[] nics =
					System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
				var macs = new System.Collections.Generic.List<string>();
				for (int i = 0; i < nics.Length; i++) {
					byte[] addr;
					try {
						addr = nics[i].GetPhysicalAddress().GetAddressBytes();
					}
					catch {
						continue;
					}
					if (addr == null || addr.Length == 0)
						continue;
					var one = new StringBuilder(addr.Length * 2);
					for (int j = 0; j < addr.Length; j++) {
						one.Append(HexDigit((addr[j] >> 4) & 0xF));
						one.Append(HexDigit(addr[j] & 0xF));
					}
					macs.Add(one.ToString());
				}
				string[] arr = macs.ToArray();
				// Ordinal sort so NIC enumeration order does not change the fingerprint.
				Array.Sort(arr, StringComparer.Ordinal);
				var joined = new StringBuilder();
				for (int i = 0; i < arr.Length; i++) {
					if (i != 0)
						joined.Append(',');
					joined.Append(arr[i]);
				}
				return joined.ToString();
			}
			catch {
				return "";
			}
		}

		static char HexDigit(int v) {
			return (char)(v < 10 ? ('0' + v) : ('A' + (v - 10)));
		}

		static uint Fnv1a32(string s) {
			uint h = 2166136261u;
			for (int i = 0; i < s.Length; i++) {
				h ^= s[i];
				h *= 16777619u;
			}
			return h;
		}
	}
}

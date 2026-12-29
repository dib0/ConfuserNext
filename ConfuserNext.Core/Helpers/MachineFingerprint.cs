using System;
using System.Collections.Generic;
using System.Text;

namespace ConfuserNext.Core.Helpers {
	/// <summary>
	///     Build-side replica of <c>ConfuserNext.Runtime.MachineBinding.Fingerprint()</c>. Used when
	///     node-locking encrypted constants: the protect step mixes the <em>expected</em> machine
	///     fingerprint into the key, and the injected runtime reconstructs it from the
	///     <em>live</em> machine. The two algorithms MUST stay byte-for-byte identical, which is why
	///     this is a deliberate, self-contained copy rather than a shared library (the runtime is a
	///     net40 IL-injection source and cannot be referenced for execution here).
	/// </summary>
	public static class MachineFingerprint {
		/// <summary>Fingerprint of the current (build) machine.</summary>
		public static uint OfCurrentMachine() {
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

		/// <summary>
		///     Parses a pre-provisioned fingerprint supplied as a hex string (e.g. obtained from the
		///     target machine ahead of time), or returns <c>null</c> if it is not valid hex.
		/// </summary>
		public static uint? Parse(string hex) {
			if (string.IsNullOrEmpty(hex))
				return null;
			if (hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
				hex = hex.Substring(2);
			uint value;
			if (uint.TryParse(hex, System.Globalization.NumberStyles.HexNumber,
			                  System.Globalization.CultureInfo.InvariantCulture, out value))
				return value;
			return null;
		}

		static string MacString() {
			try {
				System.Net.NetworkInformation.NetworkInterface[] nics =
					System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
				var macs = new List<string>();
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

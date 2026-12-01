using System;
using System.Reflection;
using System.Security.Cryptography;

namespace ConfuserNext.Runtime {
	internal static class Entangle {
		internal static volatile bool Corrupted;

		internal static void Verify(Type ownerType, string fieldName, string methodName, byte[] expectedHash) {
			try {
				FieldInfo field = ownerType.GetField(fieldName, BindingFlags.NonPublic | BindingFlags.Static);
				MethodInfo method = ownerType.GetMethod(methodName, BindingFlags.NonPublic | BindingFlags.Static);
				if (field == null || method == null) {
					Corrupted = true;
					return;
				}

				var value = field.GetValue(null) as byte[];
				if (value == null) {
					Corrupted = true;
					return;
				}

				byte[] actualHash;
				using (SHA256 sha = SHA256.Create())
					actualHash = sha.ComputeHash(value);

				if (actualHash.Length != expectedHash.Length) {
					Corrupted = true;
					return;
				}

				for (int i = 0; i < actualHash.Length; i++) {
					if (actualHash[i] != expectedHash[i]) {
						Corrupted = true;
						return;
					}
				}
			}
			catch {
				Corrupted = true;
			}
		}

		internal static void PossiblyMisbehave() {
			if (Corrupted)
				throw new InvalidOperationException();
		}
	}
}

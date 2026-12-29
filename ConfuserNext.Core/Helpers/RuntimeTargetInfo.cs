using System;
using System.Collections.Generic;
using dnlib.DotNet;
using dnlib.DotNet.MD;
using dnlib.PE;

namespace ConfuserNext.Core.Helpers {
	/// <summary>
	///     The runtime a module is compiled to target, as far as it can be determined from metadata.
	/// </summary>
	public enum TargetRuntime {
		/// <summary>Could not be determined (e.g. no TargetFrameworkAttribute, or .NET Standard).</summary>
		Unknown,

		/// <summary>.NET Framework (desktop CLR, <c>clr.dll</c>).</summary>
		NetFramework,

		/// <summary>.NET Core / .NET 5+ (CoreCLR, <c>coreclr.dll</c>).</summary>
		NetCore
	}

	/// <summary>
	///     Helpers for reasoning about which runtime and bitness a module will actually run under.
	///     Several of the lower-level anti-analysis techniques (antinet anti-debug, JIT anti-tamper,
	///     x86 native predicates) only work on a specific CLR or process bitness; these helpers let
	///     the protections warn instead of silently injecting something that does nothing — or that
	///     crashes the protected application — on an unsupported target.
	/// </summary>
	public static class RuntimeTargetInfo {
		/// <summary>
		///     Reads the raw <see cref="System.Runtime.Versioning.TargetFrameworkAttribute" /> moniker
		///     (e.g. <c>".NETCoreApp,Version=v8.0"</c>) from the assembly, or <c>null</c> if absent.
		/// </summary>
		public static string GetTargetFramework(ModuleDef module) {
			AssemblyDef asm = module?.Assembly;
			if (asm == null)
				return null;
			CustomAttribute ca = asm.CustomAttributes.Find("System.Runtime.Versioning.TargetFrameworkAttribute");
			if (ca == null || ca.ConstructorArguments.Count == 0)
				return null;
			return ca.ConstructorArguments[0].Value?.ToString();
		}

		/// <summary>
		///     Determines the target runtime from the module's <c>TargetFrameworkAttribute</c>.
		///     Returns <see cref="TargetRuntime.Unknown" /> when it cannot be decided confidently
		///     (missing attribute, or a portable .NET Standard target that may load on either CLR).
		/// </summary>
		public static TargetRuntime GetTargetRuntime(ModuleDef module) {
			string tfm = GetTargetFramework(module);
			if (string.IsNullOrEmpty(tfm))
				return TargetRuntime.Unknown;

			if (tfm.StartsWith(".NETFramework", StringComparison.OrdinalIgnoreCase))
				return TargetRuntime.NetFramework;
			if (tfm.StartsWith(".NETCoreApp", StringComparison.OrdinalIgnoreCase))
				return TargetRuntime.NetCore;

			// .NETStandard and anything else: can load on either CLR, so do not guess.
			return TargetRuntime.Unknown;
		}

		/// <summary>
		///     <c>true</c> when the module is guaranteed to run as a 32-bit process: an x86 image
		///     with the <c>Bit32Required</c> flag set. AnyCPU images (I386 machine without
		///     <c>Bit32Required</c>) run 64-bit on a 64-bit OS, where injected 32-bit native code
		///     faults, so they return <c>false</c>.
		/// </summary>
		public static bool IsGuaranteed32Bit(ModuleDef module) {
			if (module == null)
				return false;
			if (module.Machine != Machine.I386)
				return false;
			return (module.Cor20HeaderFlags & ComImageFlags.Bit32Required) != 0;
		}

		static readonly object WarnedKey = new object();

		/// <summary>
		///     Emits <paramref name="message" /> as a warning at most once per
		///     (<paramref name="module" />, <paramref name="warnId" />) pair. Phases that run
		///     per-method (control flow, reference proxy) call this so a module-wide condition is
		///     not logged once for every method.
		/// </summary>
		public static void WarnOnce(ConfuserContext context, ModuleDef module, string warnId, string message) {
			if (context == null || module == null)
				return;
			HashSet<string> warned = context.Annotations.GetOrCreate(module, WarnedKey, _ => new HashSet<string>());
			if (warned.Add(warnId))
				context.Logger.Warn(message);
		}
	}
}

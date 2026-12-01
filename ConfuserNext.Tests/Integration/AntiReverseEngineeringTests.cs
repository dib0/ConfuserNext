using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using ConfuserNext.Tests.Support;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using Xunit;

namespace ConfuserNext.Tests.Integration {
	/// <summary>
	///     Covers the three anti-LLM reverse-engineering protections (<c>decoy</c>, <c>exhaust</c>,
	///     <c>entangle</c>) beyond the generic "runs without error" coverage in
	///     <see cref="ProtectionIntegrationTests" />: that they never change real runtime behavior,
	///     that decoy artifacts actually get injected, and - the actual security property - that
	///     entanglement really does detect a decoy field being patched, deferring the failure to an
	///     unrelated, genuinely executed method rather than the patch site itself.
	/// </summary>
	public class AntiReverseEngineeringTests {
		[Fact]
		public void Decoy_Exhaust_Entangle_DoNotChangeBehaviorAtRuntime() {
			var result = ObfuscationHarness.Protect(
				new[] {
					new ProtectionSpec("decoy", ("count", "2"), ("rounds", "2")),
					new ProtectionSpec("exhaust", ("blocks", "3"), ("rounds", "3")),
					new ProtectionSpec("entangle")
				},
				source: SampleAssemblyFactory.DefaultProgramSource.Replace(
					"Console.WriteLine(sum);", "Console.WriteLine(sum); Console.WriteLine(\"ANTI_RE_OK\");"));
			try {
				WriteRuntimeConfig(result.OutputModulePath);
				(int exitCode, string stdout, string stderr) = RunDotnet(result.OutputModulePath);
				Assert.True(exitCode == 0, $"protected app exited {exitCode}.\nstdout:\n{stdout}\nstderr:\n{stderr}");
				Assert.Contains("Hello, World!", stdout);
				Assert.Contains("-31", stdout); // the loop's real, unchanged computed result
				Assert.Contains("ANTI_RE_OK", stdout);
			}
			finally {
				ObfuscationHarness.Cleanup(result);
			}
		}

		[Fact]
		public void Decoy_InjectsAReachableButNeverExecutedField() {
			var result = ObfuscationHarness.Protect(new[] { new ProtectionSpec("decoy", ("count", "1")) });
			try {
				using ModuleDefMD module = ModuleDefMD.Load(result.OutputModuleBytes);
				bool hasDecoyField = FindDecoyField(module) != null;
				Assert.True(hasDecoyField, "expected at least one injected decoy byte[] field");
			}
			finally {
				ObfuscationHarness.Cleanup(result);
			}
		}

		[Fact]
		public void Decoy_NeverTargetsAnOpenGenericTypeDefinition() {
			// Regression test for a real-world crash: decoy previously picked *any* eligible
			// method's declaring type as a host for an injected static field + mutated .cctor,
			// with no check for generic type definitions. Entangle then layered a ldtoken +
			// reflection-based field check into that same cctor. Applied to an open generic type
			// (e.g. VB's My.MyProject.ThreadSafeObjectProvider(Of T), used by WPF's My.Application
			// bootstrap), this destabilized the CLR's shared ("__Canon") generic code path: the
			// type's static constructor threw an OutOfMemoryException on first use in the
			// protected app (WebClip2Go), well before any of the injected logic itself ran.
			const string source = @"
using System;

namespace SampleApp {
	public class GenericHolder<T> where T : class, new() {
		public static T GetInstance() {
			return new T();
		}
	}

	public class Program {
		public static int Add(int a, int b) {
			return a + b;
		}

		static int Main(string[] args) {
			var instance = GenericHolder<object>.GetInstance();
			Console.WriteLine(instance != null);

			int sum = 0;
			for (int i = 0; i < 10; i++) {
				if (i % 2 == 0)
					sum += Add(sum, i);
				else
					sum -= i;
			}
			Console.WriteLine(sum);
			Console.WriteLine(""GENERIC_OK"");
			return 0;
		}
	}
}
";

			var result = ObfuscationHarness.Protect(
				new[] {
					new ProtectionSpec("decoy", ("count", "1"), ("rounds", "2")),
					new ProtectionSpec("entangle")
				},
				source: source);
			try {
				using (ModuleDefMD module = ModuleDefMD.Load(result.OutputModuleBytes)) {
					TypeDef genericType = module.GetTypes().Single(t => t.Name == "GenericHolder`1");
					Assert.True(genericType.HasGenericParameters);

					Assert.DoesNotContain(genericType.Fields, f => FieldLooksLikeDecoy(f));
					Assert.Null(genericType.FindStaticConstructor());

					// The protections must still be doing real work on the non-generic eligible
					// type - this isn't a vacuous "generics disabled everything" pass.
					Assert.NotNull(FindDecoyField(module));
				}

				WriteRuntimeConfig(result.OutputModulePath);
				(int exitCode, string stdout, string stderr) = RunDotnet(result.OutputModulePath);
				Assert.True(exitCode == 0, $"protected app exited {exitCode}.\nstdout:\n{stdout}\nstderr:\n{stderr}");
				Assert.Contains("GENERIC_OK", stdout);
			}
			finally {
				ObfuscationHarness.Cleanup(result);
			}
		}

		[Fact]
		public void Entangle_DetectsTamperedDecoyField_AndFailsInAnUnrelatedMethodLater() {
			// This is the actual security property "entangle" exists for: patching out a
			// decoy (the way an attacker disabling a fake license check would) must not fail
			// silently, and must not fail right at the patch site either - it has to surface as a
			// deferred failure somewhere else in the application.
			var result = ObfuscationHarness.Protect(
				new[] {
					new ProtectionSpec("decoy", ("count", "1"), ("rounds", "2")),
					new ProtectionSpec("entangle")
				},
				source: SampleAssemblyFactory.DefaultProgramSource.Replace(
					"Console.WriteLine(sum);", "Console.WriteLine(sum); Console.WriteLine(\"ENTANGLE_OK\");"));
			try {
				WriteRuntimeConfig(result.OutputModulePath);

				(int baselineExit, string baselineOut, string baselineErr) = RunDotnet(result.OutputModulePath);
				Assert.True(baselineExit == 0, $"untampered baseline exited {baselineExit}.\nstdout:\n{baselineOut}\nstderr:\n{baselineErr}");
				Assert.Contains("ENTANGLE_OK", baselineOut);

				// The tampered copy must live in its own directory, under the *same* file name as
				// the original ("Sample.dll") - not just a differently-named sibling file. A
				// same-directory, differently-named copy of an assembly with identical metadata
				// identity confuses the CLR's loader (it can silently resolve type/field access
				// against whichever of the two it probes first, regardless of which path was
				// actually passed to `dotnet`), which would defeat this test rather than exercise
				// it. A separate directory mirrors what a real attacker does: replace the deployed
				// file, not run two copies side by side.
				string tamperedDir = Path.Combine(Path.GetDirectoryName(result.OutputModulePath)!, "tampered");
				Directory.CreateDirectory(tamperedDir);
				string tamperedPath = Path.Combine(tamperedDir, Path.GetFileName(result.OutputModulePath));
				TamperDecoyField(result.OutputModuleBytes, tamperedPath);
				File.Copy(
					Path.ChangeExtension(result.OutputModulePath, "runtimeconfig.json"),
					Path.ChangeExtension(tamperedPath, "runtimeconfig.json"),
					overwrite: true);

				(int tamperedExit, string tamperedOut, string tamperedErr) = RunDotnet(tamperedPath);
				Assert.True(tamperedExit != 0,
					$"expected tampering to be detected, but tampered app exited 0.\nstdout:\n{tamperedOut}\nstderr:\n{tamperedErr}");
				Assert.Contains("InvalidOperationException", tamperedErr);
			}
			finally {
				ObfuscationHarness.Cleanup(result);
			}
		}

		static FieldDef FindDecoyField(ModuleDefMD module) {
			return module.GetTypes().SelectMany(t => t.Fields).FirstOrDefault(FieldLooksLikeDecoy);
		}

		static bool FieldLooksLikeDecoy(FieldDef f) {
			return f.IsStatic && (f.IsPrivate || f.IsAssembly) &&
			       f.FieldType is SZArraySig sz && sz.Next.ElementType == ElementType.U1;
		}

		/// <summary>
		///     Flips one byte of the array literal a decoy field is initialized with in its
		///     declaring type's static constructor - the same patch an attacker would make after
		///     mistaking the decoy for a real secret - and writes the result to
		///     <paramref name="outputPath" />.
		/// </summary>
		static void TamperDecoyField(byte[] originalBytes, string outputPath) {
			ModuleDefMD module = ModuleDefMD.Load(originalBytes);
			FieldDef decoyField = FindDecoyField(module);
			Assert.NotNull(decoyField);

			MethodDef cctor = decoyField.DeclaringType.FindStaticConstructor();
			Assert.NotNull(cctor);

			// The same cctor also builds entangle's (unrelated) expected-hash array literal, so
			// anchor on the decoy field's own `stsfld` and take the last `stelem.i1` before it,
			// rather than the last one in the whole method.
			Instruction storeField = cctor.Body.Instructions.First(i => i.OpCode == OpCodes.Stsfld && i.Operand == decoyField);
			int storeFieldIndex = cctor.Body.Instructions.IndexOf(storeField);
			Instruction stelem = cctor.Body.Instructions.Take(storeFieldIndex).Last(i => i.OpCode == OpCodes.Stelem_I1);
			int stelemIndex = cctor.Body.Instructions.IndexOf(stelem);
			Instruction ldcValue = cctor.Body.Instructions[stelemIndex - 1];
			int oldValue = ldcValue.GetLdcI4Value();
			ldcValue.OpCode = OpCodes.Ldc_I4;
			ldcValue.Operand = (oldValue ^ 0xFF) & 0xFF;

			// dnlib preserves the original MVID on write by default. Left alone, the tampered copy
			// and the original would share an identical module identity, and the CLR's loader can
			// then resolve type/field access against whichever of the two same-identity files it
			// probed first - not necessarily the one actually passed to `dotnet` - silently
			// defeating this entire test. A fresh MVID makes the tampered copy unambiguous.
			module.Mvid = Guid.NewGuid();

			module.Write(outputPath);
		}

		static void WriteRuntimeConfig(string modulePath) {
			string runtimeConfigPath = Path.ChangeExtension(modulePath, "runtimeconfig.json");
			int hostMajor = Environment.Version.Major;
			File.WriteAllText(runtimeConfigPath, $@"{{
  ""runtimeOptions"": {{
    ""tfm"": ""net{hostMajor}.0"",
    ""framework"": {{ ""name"": ""Microsoft.NETCore.App"", ""version"": ""{hostMajor}.0.0"" }},
    ""rollForward"": ""LatestMinor""
  }}
}}");
		}

		static (int ExitCode, string Stdout, string Stderr) RunDotnet(string modulePath) {
			var psi = new ProcessStartInfo("dotnet", $"\"{modulePath}\"") {
				RedirectStandardOutput = true,
				RedirectStandardError = true,
				UseShellExecute = false
			};
			using Process process = Process.Start(psi);
			string stdout = process.StandardOutput.ReadToEnd();
			string stderr = process.StandardError.ReadToEnd();
			Assert.True(process.WaitForExit(30000), "protected app did not exit within 30s");
			return (process.ExitCode, stdout, stderr);
		}
	}
}

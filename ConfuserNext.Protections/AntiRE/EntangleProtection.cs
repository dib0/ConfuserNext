using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using ConfuserNext.Core;
using ConfuserNext.Core.Helpers;
using ConfuserNext.Core.Services;
using ConfuserNext.Renamer;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace ConfuserNext.Protections.AntiRE {
	/// <summary>
	///     Cross-links decoy artifacts (<see cref="IDecoyService" />) with unrelated, genuinely executed
	///     code: a type's static constructor verifies (via reflection, at first use) that its decoy field
	///     still carries the bytes embedded at build time and that its decoy method still exists. If
	///     either was stripped or patched, a shared flag is set; a different, unrelated real method - the
	///     same host method the decoy call was hidden in - checks that flag every time it runs and throws.
	///     The detection site and the failure site are therefore decoupled in both time and location,
	///     which breaks the typical "patch the check, run it, confirm it works" workflow.
	/// </summary>
	[AfterProtection("Ki.Decoy")]
	internal class EntangleProtection : Protection {
		public const string _Id = "entangle";
		public const string _FullId = "Ki.Entangle";

		public override string Name {
			get { return "Entanglement Protection"; }
		}

		public override string Description {
			get { return "Cross-links decoy artifacts with unrelated, genuinely executed code, so that stripping or patching a decoy causes a deferred, decoupled failure elsewhere in the application."; }
		}

		public override string Id {
			get { return _Id; }
		}

		public override string FullId {
			get { return _FullId; }
		}

		public override ProtectionPreset Preset {
			get { return ProtectionPreset.Aggressive; }
		}

		protected override void Initialize(ConfuserContext context) { }

		protected override void PopulatePipeline(ProtectionPipeline pipeline) {
			pipeline.InsertPreStage(PipelineStage.OptimizeMethods, new EntanglePhase(this));
		}

		class EntanglePhase : ProtectionPhase {
			public EntanglePhase(EntangleProtection parent)
				: base(parent) { }

			public override ProtectionTargets Targets {
				get { return ProtectionTargets.Methods; }
			}

			public override string Name {
				get { return "Entanglement injection"; }
			}

			protected override void Execute(ConfuserContext context, ProtectionParameters parameters) {
				if (!parameters.Targets.Any())
					return;

				ModuleDef module = context.CurrentModule;

				var decoyService = context.Registry.GetService<IDecoyService>();
				if (decoyService == null)
					return;

				IReadOnlyList<DecoyRecord> decoyRecords = decoyService.GetRecords(module);
				if (decoyRecords == null || decoyRecords.Count == 0)
					return;

				var eligibleHosts = new HashSet<MethodDef>(parameters.Targets.OfType<MethodDef>());
				List<DecoyRecord> applicable = decoyRecords.Where(r => eligibleHosts.Contains(r.HostMethod)).ToList();
				if (applicable.Count == 0)
					return;

				TypeDef rtType = context.Registry.GetService<IRuntimeService>().GetRuntimeType("ConfuserNext.Runtime.Entangle");
				List<IDnlibDef> members = InjectHelper.Inject(rtType, module.GlobalType, module).ToList();

				// Resolve the injected members by their original names before marking renames them.
				var verifyMethod = (MethodDef)members.Single(m => m.Name == "Verify");
				var misbehaveMethod = (MethodDef)members.Single(m => m.Name == "PossiblyMisbehave");

				IMarkerService marker = context.Registry.GetService<IMarkerService>();
				INameService name = context.Registry.GetService<INameService>();
				foreach (IDnlibDef member in members)
					name.MarkHelper(member, marker, Parent);

				IMethod getTypeFromHandle = module.Import(typeof(Type).GetMethod("GetTypeFromHandle"));

				foreach (DecoyRecord record in applicable) {
					EmitVerifyCall(module, record, verifyMethod, getTypeFromHandle);
					EmitMisbehaveCall(record.HostMethod, misbehaveMethod);
				}
			}

			static void EmitVerifyCall(ModuleDef module, DecoyRecord record, MethodDef verifyMethod, IMethod getTypeFromHandle) {
				MethodDef cctor = record.DeclaringType.FindStaticConstructor();
				if (cctor == null)
					return; // Decoy always creates one; defensive guard only.

				byte[] expectedHash;
				using (SHA256 sha = SHA256.Create())
					expectedHash = sha.ComputeHash(record.KeyBytes);

				var instrs = new List<Instruction> {
					Instruction.Create(OpCodes.Ldtoken, record.DeclaringType),
					Instruction.Create(OpCodes.Call, getTypeFromHandle),
					Instruction.Create(OpCodes.Ldstr, record.KeyField.Name),
					Instruction.Create(OpCodes.Ldstr, record.CheckMethod.Name),
					Instruction.CreateLdcI4(expectedHash.Length),
					Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Byte.ToTypeDefOrRef())
				};
				for (int i = 0; i < expectedHash.Length; i++) {
					instrs.Add(Instruction.Create(OpCodes.Dup));
					instrs.Add(Instruction.CreateLdcI4(i));
					instrs.Add(Instruction.CreateLdcI4(expectedHash[i]));
					instrs.Add(Instruction.Create(OpCodes.Stelem_I1));
				}
				instrs.Add(Instruction.Create(OpCodes.Call, verifyMethod));

				// Insert right before the final instruction (the cctor's `ret`), so this runs after
				// the decoy's own field-initializing code, which Decoy inserted at the head of the body.
				int insertAt = Math.Max(0, cctor.Body.Instructions.Count - 1);
				for (int i = instrs.Count - 1; i >= 0; i--)
					cctor.Body.Instructions.Insert(insertAt, instrs[i]);
			}

			static void EmitMisbehaveCall(MethodDef host, MethodDef misbehaveMethod) {
				if (host.Body == null || host.Body.Instructions.Count == 0)
					return;
				host.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Call, misbehaveMethod));
			}
		}
	}
}

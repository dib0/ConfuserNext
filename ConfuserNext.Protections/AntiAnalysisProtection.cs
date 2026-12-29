using System.Collections.Generic;
using System.Linq;
using ConfuserNext.Core;
using ConfuserNext.Core.Helpers;
using ConfuserNext.Core.Services;
using ConfuserNext.Renamer;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace ConfuserNext.Protections {
	[BeforeProtection("Ki.ControlFlow")]
	internal class AntiAnalysisProtection : Protection {
		public const string _Id = "anti analysis";
		public const string _FullId = "Ki.AntiAnalysis";

		public override string Name {
			get { return "Anti Analysis Protection"; }
		}

		public override string Description {
			get {
				return "This protection detects dynamic-analysis environments (attached profilers, " +
				       "instruction-level tracers/emulators and, optionally, virtual machines and " +
				       "sandboxes) and terminates the process when one is found.";
			}
		}

		public override string Id {
			get { return _Id; }
		}

		public override string FullId {
			get { return _FullId; }
		}

		public override ProtectionPreset Preset {
			// Opt-in: timing/VM detection can misfire on heavily throttled hardware or inside
			// legitimately virtualised deployments, so it is not part of any preset.
			get { return ProtectionPreset.None; }
		}

		protected override void Initialize(ConfuserContext context) {
			//
		}

		protected override void PopulatePipeline(ProtectionPipeline pipeline) {
			pipeline.InsertPreStage(PipelineStage.ProcessModule, new AntiAnalysisPhase(this));
		}

		class AntiAnalysisPhase : ProtectionPhase {
			public AntiAnalysisPhase(AntiAnalysisProtection parent)
				: base(parent) { }

			public override ProtectionTargets Targets {
				get { return ProtectionTargets.Modules; }
			}

			public override string Name {
				get { return "Anti-analysis injection"; }
			}

			protected override void Execute(ConfuserContext context, ProtectionParameters parameters) {
				TypeDef rtType = context.Registry.GetService<IRuntimeService>()
					.GetRuntimeType("ConfuserNext.Runtime.AntiAnalysis");

				var marker = context.Registry.GetService<IMarkerService>();
				var name = context.Registry.GetService<INameService>();

				foreach (ModuleDef module in parameters.Targets.OfType<ModuleDef>()) {
					// Timing + profiler detection are always on; VM/sandbox artifact scanning is
					// opt-in (high false-positive risk in real VMs/containers).
					bool scanVm = parameters.GetParameter(context, module, "vm", false);
					int flags = scanVm ? 1 : 0;

					IEnumerable<IDnlibDef> members = InjectHelper.Inject(rtType, module.GlobalType, module);

					var init = (MethodDef)members.Single(method => method.Name == "Initialize");

					// Replace the Mutation.KeyI0 placeholder read inside the injected Flags() with the
					// real flag constant, then drop the Flags() indirection back into the caller.
					var flagsMethod = (MethodDef)members.Single(method => method.Name == "Flags");
					MutationHelper.InjectKey(flagsMethod, 0, flags);

					MethodDef cctor = module.GlobalType.FindStaticConstructor();
					cctor.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Call, init));

					foreach (IDnlibDef member in members)
						name.MarkHelper(member, marker, (Protection)Parent);
				}
			}
		}
	}
}

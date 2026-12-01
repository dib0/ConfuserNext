using System;
using System.Collections.Generic;
using System.Linq;
using ConfuserNext.Core;
using ConfuserNext.Core.Services;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace ConfuserNext.Protections.AntiRE {
	/// <summary>
	///     Injects chains of provably-dead opaque-predicate branches at the start of marked methods.
	///     The branches never execute - correctness is unaffected - but they inflate the amount of
	///     control flow and arithmetic a static/symbolic analyzer (or an LLM reading decompiled output)
	///     has to wade through before it can conclude the extra code is unreachable.
	/// </summary>
	[BeforeProtection("Ki.AntiTamper")]
	internal class ExhaustProtection : Protection {
		public const string _Id = "exhaust";
		public const string _FullId = "Ki.Exhaust";

		public override string Name {
			get { return "Exhaustion Protection"; }
		}

		public override string Description {
			get { return "Injects chains of provably-dead opaque-predicate branches to inflate the cost of static/symbolic analysis and decompiled output size, without changing runtime behavior."; }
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
			pipeline.InsertPreStage(PipelineStage.ProcessModule, new ExhaustPhase(this));
		}

		class ExhaustPhase : ProtectionPhase {
			public ExhaustPhase(ExhaustProtection parent)
				: base(parent) { }

			public override ProtectionTargets Targets {
				get { return ProtectionTargets.Methods; }
			}

			public override string Name {
				get { return "Exhaustion injection"; }
			}

			protected override void Execute(ConfuserContext context, ProtectionParameters parameters) {
				if (!parameters.Targets.Any())
					return;

				ModuleDef module = context.CurrentModule;
				RandomGenerator random = context.Registry.GetService<IRandomService>().GetRandomGenerator(_FullId);
				IMethod maxMethod = module.Import(typeof(Math).GetMethod("Max", new[] { typeof(int), typeof(int) }));

				foreach (MethodDef method in parameters.Targets.OfType<MethodDef>()) {
					if (method.Body == null || method.IsConstructor || method.Body.Instructions.Count == 0)
						continue;

					int blocks = parameters.GetParameter(context, method, "blocks", 3);
					int rounds = parameters.GetParameter(context, method, "rounds", 3);
					InjectExhaustion(module, method, random, maxMethod, blocks, rounds);
				}
			}

			static void InjectExhaustion(ModuleDef module, MethodDef method, RandomGenerator random, IMethod maxMethod, int blocks, int rounds) {
				Instruction originalFirst = method.Body.Instructions[0];

				var local = new Local(module.CorLibTypes.Int32);
				method.Body.Variables.Add(local);

				var prepend = new List<Instruction>();
				for (int b = 0; b < Math.Max(1, blocks); b++) {
					List<Instruction> guard = OpaquePredicate.BuildAlwaysFalseGuard(module, random, rounds, originalFirst);
					prepend.AddRange(guard);

					// Dead filler: never reached at runtime, exists only to bulk up decompiled output.
					prepend.Add(Instruction.Create(OpCodes.Ldloc, local));
					prepend.Add(Instruction.CreateLdcI4(b + 1));
					prepend.Add(Instruction.Create(OpCodes.Call, maxMethod));
					prepend.Add(Instruction.Create(OpCodes.Stloc, local));
				}

				for (int i = prepend.Count - 1; i >= 0; i--)
					method.Body.Instructions.Insert(0, prepend[i]);
			}
		}
	}
}

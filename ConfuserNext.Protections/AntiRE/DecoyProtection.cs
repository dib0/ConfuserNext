using System;
using System.Collections.Generic;
using System.Linq;
using ConfuserNext.Core;
using ConfuserNext.Core.Services;
using ConfuserNext.Renamer;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace ConfuserNext.Protections.AntiRE {
	/// <summary>
	///     Exposes the decoy artifacts a module received, so other protections (e.g. entanglement) can
	///     cross-link their integrity with genuinely executed code.
	/// </summary>
	public interface IDecoyService {
		IReadOnlyList<DecoyRecord> GetRecords(ModuleDef module);
	}

	/// <summary>
	///     Describes a single decoy field/method pair injected into a type, and the real method whose
	///     entry was used to host the (never-taken) call to it.
	/// </summary>
	public sealed class DecoyRecord {
		public TypeDef DeclaringType { get; set; }
		public FieldDef KeyField { get; set; }
		public byte[] KeyBytes { get; set; }
		public MethodDef CheckMethod { get; set; }
		public MethodDef HostMethod { get; set; }
	}

	/// <summary>
	///     Injects plausible-looking but functionally inert decoy fields, methods and call sites
	///     ("poison") to mislead automated - including LLM-driven - reverse-engineering of the assembly.
	///     Each decoy is reachable in the call graph (a legitimate-looking method calls it) but never
	///     actually executes, because the call is guarded by a provably-always-false predicate.
	/// </summary>
	[BeforeProtection("Ki.ControlFlow", "Ki.AntiTamper")]
	internal class DecoyProtection : Protection, IDecoyService {
		public const string _Id = "decoy";
		public const string _FullId = "Ki.Decoy";
		public const string _ServiceId = "Ki.Decoy";

		static readonly string[] DecoyMethodNames = {
			"ValidateLicense", "CheckEntitlement", "VerifySignature", "DecryptPayload",
			"RefreshActivationToken", "ValidateDeviceFingerprint", "CheckSubscriptionStatus",
			"VerifyIntegrityToken"
		};

		static readonly string[] DecoyFieldNames = {
			"_licenseKey", "_activationToken", "_entitlementSeed", "_deviceFingerprint",
			"_integritySalt", "_subscriptionToken"
		};

		readonly Dictionary<ModuleDef, List<DecoyRecord>> records = new Dictionary<ModuleDef, List<DecoyRecord>>();

		public override string Name {
			get { return "Decoy Injection Protection"; }
		}

		public override string Description {
			get { return "Injects plausible-looking but inert decoy fields, methods and call sites to mislead automated (including LLM-driven) reverse-engineering of the assembly."; }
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

		protected override void Initialize(ConfuserContext context) {
			context.Registry.RegisterService(_ServiceId, typeof(IDecoyService), this);
		}

		protected override void PopulatePipeline(ProtectionPipeline pipeline) {
			pipeline.InsertPreStage(PipelineStage.ProcessModule, new DecoyPhase(this));
		}

		public IReadOnlyList<DecoyRecord> GetRecords(ModuleDef module) {
			List<DecoyRecord> list;
			if (records.TryGetValue(module, out list))
				return list;
			return new DecoyRecord[0];
		}

		class DecoyPhase : ProtectionPhase {
			public DecoyPhase(DecoyProtection parent)
				: base(parent) { }

			public override ProtectionTargets Targets {
				get { return ProtectionTargets.Methods; }
			}

			public override string Name {
				get { return "Decoy injection"; }
			}

			protected override void Execute(ConfuserContext context, ProtectionParameters parameters) {
				if (!parameters.Targets.Any())
					return;

				var self = (DecoyProtection)Parent;
				ModuleDef module = context.CurrentModule;
				RandomGenerator random = context.Registry.GetService<IRandomService>().GetRandomGenerator(_FullId);
				IMarkerService marker = context.Registry.GetService<IMarkerService>();
				INameService name = context.Registry.GetService<INameService>();

				int perType = parameters.GetParameter(context, module, "count", 1);
				int rounds = parameters.GetParameter(context, module, "rounds", 2);

				var moduleRecords = new List<DecoyRecord>();
				self.records[module] = moduleRecords;

				var doneTypes = new HashSet<TypeDef>();

				foreach (MethodDef host in parameters.Targets.OfType<MethodDef>()) {
					if (host.Body == null || host.IsConstructor || host.Body.Instructions.Count == 0)
						continue;

					TypeDef declType = host.DeclaringType;
					// Open generic type definitions (e.g. VB's My.MyProject.ThreadSafeObjectProvider(Of T))
					// can't safely host a synthetic static field + mutated .cctor: the field is only
					// reliably inspectable via reflection once a concrete instantiation exists, and
					// adding/clearing BeforeFieldInit here destabilizes shared ("__Canon") generic code
					// paths at type-load/JIT time - observed in the wild as an OutOfMemoryException
					// thrown out of the type's static constructor on first use. Other protections in
					// this codebase (e.g. ControlFlow/CFContext.cs, ReferenceProxy/MildMode.cs) apply the
					// same HasGenericParameters guard for the same reason.
					if (declType == null || declType.HasGenericParameters || !doneTypes.Add(declType))
						continue;

					for (int i = 0; i < Math.Max(1, perType); i++) {
						DecoyRecord record = InjectDecoy(module, declType, host, random, rounds, name, marker, self);
						name.MarkHelper(record.KeyField, marker, self);
						name.MarkHelper(record.CheckMethod, marker, self);
						moduleRecords.Add(record);
					}
				}
			}

			static DecoyRecord InjectDecoy(ModuleDef module, TypeDef declType, MethodDef host, RandomGenerator random, int rounds,
				INameService name, IMarkerService marker, ConfuserComponent self) {
				var suffix = new byte[4];
				random.NextBytes(suffix, 0, 4);

				string fieldName = DecoyFieldNames[suffix[0] % DecoyFieldNames.Length] + "_" + suffix[1].ToString("x2");
				string methodName = DecoyMethodNames[suffix[2] % DecoyMethodNames.Length] + suffix[3].ToString("x2");

				var keyBytes = new byte[16];
				random.NextBytes(keyBytes, 0, 16);

				var fieldSig = new FieldSig(new SZArraySig(module.CorLibTypes.Byte));
				var field = new FieldDefUser(fieldName, fieldSig, FieldAttributes.Private | FieldAttributes.Static);
				declType.Fields.Add(field);

				InitializeField(declType, module, field, keyBytes, name, marker, self);

				var method = new MethodDefUser(methodName, MethodSig.CreateStatic(module.CorLibTypes.Boolean),
					MethodImplAttributes.Managed, MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig);
				method.Body = new CilBody();
				method.Body.Instructions.Add(Instruction.Create(OpCodes.Ldsfld, field));
				method.Body.Instructions.Add(Instruction.Create(OpCodes.Ldlen));
				method.Body.Instructions.Add(Instruction.Create(OpCodes.Conv_I4));
				method.Body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4_0));
				method.Body.Instructions.Add(Instruction.Create(OpCodes.Cgt));
				method.Body.Instructions.Add(Instruction.Create(OpCodes.Ret));
				declType.Methods.Add(method);

				Instruction originalFirst = host.Body.Instructions[0];
				List<Instruction> guard = OpaquePredicate.BuildAlwaysFalseGuard(module, random, rounds, originalFirst);
				guard.Add(Instruction.Create(OpCodes.Call, method));
				guard.Add(Instruction.Create(OpCodes.Pop));

				for (int i = guard.Count - 1; i >= 0; i--)
					host.Body.Instructions.Insert(0, guard[i]);

				return new DecoyRecord {
					DeclaringType = declType,
					KeyField = field,
					KeyBytes = keyBytes,
					CheckMethod = method,
					HostMethod = host
				};
			}

			static void InitializeField(TypeDef declType, ModuleDef module, FieldDef field, byte[] data,
				INameService name, IMarkerService marker, ConfuserComponent self) {
				// Entangle's runtime check lives in this cctor and must run before the type is used
				// at all, not just before its static fields are touched - the decoy field is only
				// ever read from the (never-executed) decoy method, so with BeforeFieldInit left set
				// the CLR would be free to defer - or never actually trigger - the cctor entirely.
				declType.Attributes &= ~TypeAttributes.BeforeFieldInit;

				MethodDef cctor = declType.FindStaticConstructor();
				if (cctor == null) {
					cctor = new MethodDefUser(".cctor", MethodSig.CreateStatic(module.CorLibTypes.Void),
						MethodImplAttributes.Managed,
						MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName);
					cctor.Body = new CilBody();
					cctor.Body.Instructions.Add(Instruction.Create(OpCodes.Ret));
					declType.Methods.Add(cctor);
					name.MarkHelper(cctor, marker, self);
				}

				var init = new List<Instruction> {
					Instruction.CreateLdcI4(data.Length),
					Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Byte.ToTypeDefOrRef())
				};
				for (int i = 0; i < data.Length; i++) {
					init.Add(Instruction.Create(OpCodes.Dup));
					init.Add(Instruction.CreateLdcI4(i));
					init.Add(Instruction.CreateLdcI4(data[i]));
					init.Add(Instruction.Create(OpCodes.Stelem_I1));
				}
				init.Add(Instruction.Create(OpCodes.Stsfld, field));

				for (int i = init.Count - 1; i >= 0; i--)
					cctor.Body.Instructions.Insert(0, init[i]);
			}
		}
	}
}

using System;
using System.Collections.Generic;
using ConfuserNext.Core.Services;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace ConfuserNext.Protections.AntiRE {
	/// <summary>
	///     Builds IL sequences for predicates that are provably false for every possible input,
	///     but require following several rounds of arithmetic to prove so under static/symbolic analysis.
	/// </summary>
	internal static class OpaquePredicate {
		/// <summary>
		///     Emits a sequence of instructions that seeds a value from <see cref="Environment.TickCount" />,
		///     mixes it through <paramref name="rounds" /> rounds of modular arithmetic, and branches to
		///     <paramref name="skipTarget" /> whenever the final predicate is false - which is always the
		///     case, because the square of any 32-bit integer can never leave a signed remainder of 2 when
		///     divided by 4 (squares are congruent to 0 or 1 mod 4, and a signed remainder never carries the
		///     opposite sign of its dividend).
		/// </summary>
		public static List<Instruction> BuildAlwaysFalseGuard(ModuleDef module, RandomGenerator random, int rounds, Instruction skipTarget) {
			var tickCount = module.Import(typeof(Environment).GetMethod("get_TickCount"));

			var instrs = new List<Instruction> {
				Instruction.Create(OpCodes.Call, tickCount)
			};

			var buf = new byte[4];
			int roundCount = Math.Max(1, rounds);
			for (int i = 0; i < roundCount; i++) {
				random.NextBytes(buf, 0, 4);
				int multiplier = BitConverter.ToInt32(buf, 0) | 1; // odd multiplier; purely cosmetic
				random.NextBytes(buf, 0, 4);
				int addend = BitConverter.ToInt32(buf, 0);

				instrs.Add(Instruction.CreateLdcI4(multiplier));
				instrs.Add(Instruction.Create(OpCodes.Mul));
				instrs.Add(Instruction.CreateLdcI4(addend));
				instrs.Add(Instruction.Create(OpCodes.Add));
			}

			instrs.Add(Instruction.Create(OpCodes.Dup));
			instrs.Add(Instruction.Create(OpCodes.Mul));
			instrs.Add(Instruction.CreateLdcI4(4));
			instrs.Add(Instruction.Create(OpCodes.Rem));
			instrs.Add(Instruction.CreateLdcI4(2));
			instrs.Add(Instruction.Create(OpCodes.Ceq));
			instrs.Add(Instruction.Create(OpCodes.Brfalse, skipTarget));

			return instrs;
		}
	}
}

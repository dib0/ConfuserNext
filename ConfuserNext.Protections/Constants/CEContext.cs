using System;
using System.Collections.Generic;
using ConfuserNext.Core;
using ConfuserNext.Core.Services;
using ConfuserNext.DynCipher;
using ConfuserNext.Renamer;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace ConfuserNext.Protections.Constants {
	internal class CEContext {
		public ConfuserContext Context;
		public ConstantProtection Protection;
		public ModuleDef Module;

		public FieldDef BufferField;
		public FieldDef DataField;
		public TypeDef DataType;
		public MethodDef InitMethod;

		public int DecoderCount;
		public List<Tuple<MethodDef, DecoderDesc>> Decoders;

		public EncodeElements Elements;
		public List<uint> EncodedBuffer;

		public Mode Mode;
		public IEncodeMode ModeHandler;

		// Node-lock: when enabled, the encryption key seed is XOR-mixed with a machine fingerprint
		// so the constants only decrypt on a matching machine. NodeLockFingerprint is the expected
		// (build-side) value; MachineBindingMethod is the injected runtime method that recovers the
		// live value at run time.
		public bool NodeLock;
		public uint NodeLockFingerprint;
		public MethodDef MachineBindingMethod;

		public IDynCipherService DynCipher;
		public IMarkerService Marker;
		public INameService Name;
		public RandomGenerator Random;

		public TypeDef CfgCtxType;
		public MethodDef CfgCtxCtor;
		public MethodDef CfgCtxNext;
		public Dictionary<MethodDef, List<Tuple<Instruction, uint, IMethod>>> ReferenceRepl;
	}

	internal class DecoderDesc {
		public object Data;
		public byte InitializerID;
		public byte NumberID;
		public byte StringID;
	}
}
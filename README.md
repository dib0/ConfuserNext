ConfuserNext
========
ConfuserNext is an open-source protector for .NET applications.
It is a modernized continuation of [ConfuserEx](https://github.com/yck1509/ConfuserEx), which was
itself the successor of the original [Confuser](http://confuser.codeplex.com) project.

NOTICE
======
ConfuserEx was discontinued and unmaintained. ConfuserNext picks the project back up and brings it
to current .NET tooling (SDK-style projects, .NET Framework 4.8, .NET 8 and .NET 10), starting with
this rename. Other forked projects can be found in [this issue](https://github.com/yck1509/ConfuserEx/issues/671).

Features
--------
* Supports .NET Framework 4.8, .NET 8.0 and .NET 10.0
* Symbol renaming (Support WPF/BAML)
* Protection against debuggers/profilers
* Protection against dynamic analysis (attached profilers and instruction-level emulators/tracers, with optional VM/sandbox detection)
* Protection against memory dumping
* Protection against tampering (method encryption)
* Control flow obfuscation
* Constant/resources encryption
* Reference hiding proxies
* Disable decompilers
* Embedding dependency
* Compressing output
* Extensible plugin API
* Anti-LLM reverse-engineering: decoy injection, analysis exhaustion, artifact entanglement
* Many more are coming!

Anti-LLM Reverse Engineering
-----------------------------
Inspired by [qybaihe/bla](https://github.com/qybaihe/bla)'s "poison-exhaust-entangle" approach to
raising the cost of automated (including LLM-driven) reverse-engineering, ConfuserNext ships three
protections built on the same idea, adapted to .NET/MSIL:

* `decoy` - injects plausible-looking but inert fields, methods and call sites (e.g. fake license
  or signature checks) that are reachable in the call graph but never actually execute, to mislead
  analysis that pattern-matches on names and call structure.
* `exhaust` - injects chains of provably-dead opaque-predicate branches that don't change runtime
  behavior, but inflate the amount of control flow and decompiled output a static/symbolic analyzer
  has to work through.
* `entangle` - cross-links decoy artifacts with unrelated, genuinely executed code, so that
  stripping or patching a decoy causes a deferred failure elsewhere in the application, decoupled
  from the original tamper site.

Usage
-----
`ConfuserNext.CLI <path to project file>`

The project file is a ConfuserNext Project (*.crproj).
The format of project file can be found in docs\ProjectFormat.md

License
-------
See LICENSE file for details.

Credits
-------
**[0xd4d](https://github.com/yck1509)** for the original work!  
**[qybaihe/bla](https://github.com/qybaihe/bla)** for the poison-exhaust-entangle concept behind the
`decoy`, `exhaust` and `entangle` protections.

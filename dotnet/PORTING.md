# Porting a plugin to Silkroad.Smc

The C++ codec of a plugin (`cpp/include/silkroad/smc/plugins/<name>.h` and `cpp/src/plugins/<name>.cpp`) is the source of truth. The .NET port must
behave the same, and the shared vectors in `../vectors/<game build>/` prove it. UserControl
(`src/Silkroad.Smc/Plugins/UserControl/`) is the worked example: copy its shape.

## Files to add

For a plugin `Foo` (C++ `foo.h`):

| File | Content |
|------|---------|
| `src/Silkroad.Smc/Plugins/Foo/FooCodec.cs` | `public static class FooCodec`: opcode constants, `Build...` for each request, `TryParse...` for each answer |
| `src/Silkroad.Smc/Plugins/Foo/<Result>.cs` | One public class per decoded answer (and per row type), read-only properties, `internal` constructor, XML docs |
| `../vectors/<game build>/foo.txt` | The vectors of the plugin (below) |
| `tests/Silkroad.Smc.Tests/FooVectorTests.cs` | The vector theory |
| `../cpp/tests/test_smc_vectors.cpp` | A `FooCase` function and a `RunFile("foo.txt", n, FooCase)` line |

Namespace: `Silkroad.Smc.Plugins.Foo`. No game build in a name. Do not add a profile or abstraction layer.

## Naming and shape

- C++ `kOpXxx` becomes `OpXxx`; `BuildXxx(...)` stays `BuildXxx`; `ParseXxx(pkt, out, why)` becomes
  `TryParseXxx(Packet, out Result? result, out string? error)` with `[NotNullWhen]` attributes.
- A builder that refuses its input (the C++ one returns opcode 0) returns `new Packet()`.
- Decode with the internal `BodyReader` (`TryU8/U16/U32/TryBytes/TryString`) and encode with `BodyWriter`. Text that
  is raw on the wire stays `byte[]`. A builder that takes `string` also takes `Encoding? encoding = null` and goes
  through `WireText.Encode`, so text outside ASCII is never sent in a guessed encoding.
- Every check the C++ codec makes (opcode, truncation, trailing bytes, limits) is made in the same order with
  the same outcome. If the C++ ignores trailing bytes, so does the port.
- No static state, nullable enabled, XML docs on every public type and member, no logging.
- Keep the codec free of any connection. A plugin that needs the session gets a small class later
  that calls `SmcSession.RequestAsync`, `RequestFromShardAsync` or `RequestMassiveAsync`; do that only when asked.

## Vectors

1. Read the header of `session.txt` and `usercontrol.txt` and `../vectors/README.md` for the format.
2. One file per plugin, first lines `# build: vsro-1.188`, then a comment block that defines each `kind` and its fields.
3. Cover every message of the plugin: each request (`c2s`, exact bytes, plus every refusal) and each answer
   (`s2c`: normal, boundary values, every truncation, wrong opcode, trailing bytes if the C++ tolerates them).
4. Take bytes from the existing C++ test of the plugin first (`cpp/tests/test_smc_<plugin>.cpp`), then from captures, and only
   then generate them with a script from the documented layout. Say which in the header ("Byte sources").
5. Both implementations must pass the same file. Put the file in `vectors/<game build>/`.

## Test

1. Add the C++ `FooCase` and file line, build and run `ctest` (`test_smc_vectors`).
2. Add `FooVectorTests` (copy `UserControlVectorTests.cs`; `TheFileHoldsAllItsCases` pins a minimum count).
3. `dotnet test dotnet/Silkroad.Smc.sln -c Release`, and `dotnet test dotnet/tests/Silkroad.Smc.Tests -c Release -p:LibTfm=netstandard2.1`.
4. Check that a vector really bites: change one byte in the file, both suites must fail, then restore it.

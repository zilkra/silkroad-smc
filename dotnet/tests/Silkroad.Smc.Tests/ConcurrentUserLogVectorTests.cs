using System.Collections.Generic;
using Silkroad.Net;
using Silkroad.Smc.Plugins.ConcurrentUserLog;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/concurrent_user_log.txt.</summary>
    public class ConcurrentUserLogVectorTests
    {
        private const string File = "concurrent_user_log.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 21);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "request":
                    VectorChecks.AssertBuilt(c, ConcurrentUserLogCodec.BuildGetConcurrentUserLog(
                        (ushort)c.Num("period_u16"), (byte)c.Num("shard_u8"), c.Str("begin"), c.Str("end")));
                    break;

                case "log_result":
                    bool ok = ConcurrentUserLogCodec.TryParseGetConcurrentUserLog(VectorChecks.PacketOf(c), out GetConcurrentUserLogResult? result, out string? error);
                    if (VectorChecks.AssertDecoded(c, ok))
                    {
                        Assert.Null(error);
                        Assert.Equal(c.Num("header_u16"), (uint)result!.Header);
                        Assert.Equal(c.Dec("shards"), result.Shards.Count);
                        Assert.Equal(c.Dec("periods"), result.Periods.Count);
                        for (int i = 0; i < result.Shards.Count; i++)
                        {
                            Assert.Equal(c.Bytes("s" + i + "_raw"), result.Shards[i].Record.Raw);
                        }
                        for (int i = 0; i < result.Periods.Count; i++)
                        {
                            Assert.Equal(c.Bytes("p" + i + "_raw"), result.Periods[i].Record.Raw);
                        }
                    }
                    else
                    {
                        Assert.NotNull(error);
                    }
                    break;

                case "constant":
                    Assert.Equal(c.Num("value_u32"), Constant(c.Raw("name")));
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "log_result": return ConcurrentUserLogCodec.OpLogResult;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}

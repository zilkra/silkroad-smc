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
            Assert.True(VectorFile.Load(File).Count >= 16);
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
                        (ushort)c.Num("shard_u16"), (byte)c.Num("period_u8"), c.Str("begin"), c.Str("end")));
                    break;

                case "log_result":
                    bool ok = ConcurrentUserLogCodec.TryParseGetConcurrentUserLog(VectorChecks.PacketOf(c), out GetConcurrentUserLogResult? result, out string? error);
                    if (VectorChecks.AssertDecoded(c, ok))
                    {
                        Assert.Null(error);
                        Assert.Equal(c.Num("header_u16"), (uint)result!.ShardId);
                        Assert.Equal(c.Dec("records"), result.Records.Count);
                        for (int i = 0; i < result.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            LogRecord row = result.Records[i];
                            Assert.Equal(c.Raw(p + "begin"), TimeText(row.Begin));
                            Assert.Equal(c.Raw(p + "end"), TimeText(row.End));
                            Assert.Equal(c.Num(p + "shard_u16"), (uint)row.ShardId);
                            Assert.Equal(c.Num(p + "users_u32"), row.Users);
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

        private static string TimeText(LogTime t) =>
            t.Year + "," + t.Month + "," + t.Day + "," + t.Hour + "," + t.Minute + "," + t.Second + "," + t.Fraction;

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

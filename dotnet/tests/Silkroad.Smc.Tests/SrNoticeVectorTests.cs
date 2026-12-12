using System.Collections.Generic;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrNotice;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/sr_notice.txt.</summary>
    public class SrNoticeVectorTests
    {
        private const string File = "sr_notice.txt";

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
                    switch (c.Raw("message"))
                    {
                        case "send_notice":
                            VectorChecks.AssertBuilt(c, SrNoticeCodec.BuildSendNotice(c.Str("text")));
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    break;

                case "send_result":
                    bool ok = SrNoticeCodec.TryParseSendNoticeResult(VectorChecks.PacketOf(c), out SendNoticeResult? result, out string? error);
                    if (VectorChecks.AssertDecoded(c, ok))
                    {
                        Assert.Null(error);
                        Assert.Equal(c.Num("result_u8"), (uint)result!.Result);
                        Assert.Equal(c.Num("shard_u16"), (uint)result.ShardId);
                        Assert.Equal(c.Bytes("text"), result.Text);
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
                case "inner_send_notice": return SrNoticeCodec.OpInnerSendNotice;
                case "send_notice_result": return SrNoticeCodec.OpSendNoticeResult;
                case "max_notice_bytes": return SrNoticeCodec.MaxNoticeBytes;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}

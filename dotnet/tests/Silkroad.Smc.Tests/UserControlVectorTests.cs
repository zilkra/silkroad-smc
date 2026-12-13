using System.Collections.Generic;
using System.Linq;
using Silkroad.Net;
using Silkroad.Smc.Plugins.UserControl;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/usercontrol.txt.</summary>
    public class UserControlVectorTests
    {
        private const string File = "usercontrol.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 44);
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
                        case "query":
                            VectorChecks.AssertBuilt(c, UserControlCodec.BuildUserQuery(c.Str("text")));
                            break;
                        case "ban":
                            VectorChecks.AssertBuilt(c, UserControlCodec.BuildBan(c.Str("text")));
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    break;

                case "user_list":
                    bool listOk = UserControlCodec.TryParseUserList(VectorChecks.PacketOf(c), out UserListResult? list, out string? listError);
                    if (VectorChecks.AssertDecoded(c, listOk))
                    {
                        Assert.Null(listError);
                        Assert.Equal(c.Num("page_u8"), (uint)list!.Result);
                        Assert.Equal(c.Num("extra_u8"), (uint)list.Extra);
                        Assert.Equal(c.Dec("rows"), list.Rows.Count);
                        for (int i = 0; i < list.Rows.Count; i++)
                        {
                            string r = "r" + i + "_";
                            UserRow row = list.Rows[i];
                            Assert.Equal(c.Num(r + "client_ip_u32"), row.ClientIp);
                            Assert.Equal(c.Num(r + "jid_u32"), row.Jid);
                            Assert.Equal(c.Num(r + "grade_u8"), (uint)row.Grade);
                            Assert.Equal(c.Bytes(r + "user_id"), row.UserId);
                            Assert.Equal(c.Num(r + "content_u8"), (uint)row.ContentId);
                            Assert.Equal(c.Num(r + "shard_u16"), (uint)row.ShardId);
                            Assert.Equal(c.Bytes(r + "login_time"), row.LoginTime);
                            if (c.Has(r + "client_ip_text"))
                            {
                                Assert.Equal(c.Raw(r + "client_ip_text"), row.ClientIpText);
                            }
                            if (c.Has(r + "login_time_text"))
                            {
                                Assert.Equal(c.Raw(r + "login_time_text"), row.LoginTimeText);
                            }
                        }
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "ban_result":
                    bool banOk = UserControlCodec.TryParseBanResult(VectorChecks.PacketOf(c), out BanResult? ban, out string? banError);
                    if (VectorChecks.AssertDecoded(c, banOk))
                    {
                        Assert.Null(banError);
                        Assert.Equal(c.Num("result_u8"), (uint)ban!.Result);
                        Assert.Equal(c.Flag("failed"), ban.Failed);
                        Assert.Equal(c.Num("reason_u8"), (uint)ban.Reason);
                        Assert.Equal(c.Str("reason_text"), UserControlCodec.BanReasonText(ban.Reason));
                    }
                    else
                    {
                        Assert.NotNull(banError);
                    }
                    break;

                case "ban_reason_text":
                    Assert.Equal(c.Str("text"), UserControlCodec.BanReasonText((byte)c.Num("reason_u8")));
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }
    }
}

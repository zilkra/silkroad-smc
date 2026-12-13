using System.Collections.Generic;
using System.Linq;
using Silkroad.Net;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/session.txt.</summary>
    public class SessionVectorTests
    {
        private const string File = "session.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            // A parse that finds nothing must not pass.
            Assert.True(VectorFile.Load(File).Count >= 54);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "empty_request":
                    Packet built;
                    switch (c.Raw("message"))
                    {
                        case "keepalive":
                            built = SessionCodec.BuildKeepAlive();
                            break;
                        case "architecture":
                            built = SessionCodec.BuildArchitectureRequest();
                            break;
                        case "user_poll":
                            built = SessionCodec.BuildUserPollRequest();
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    VectorChecks.AssertBuilt(c, built);
                    break;

                case "ident":
                    VectorChecks.AssertBuilt(c, SessionCodec.BuildIdentRequest());
                    break;

                case "ident_reply":
                    bool identOk = SessionCodec.TryParseIdentName(VectorChecks.PacketOf(c), out string? identName);
                    if (VectorChecks.AssertDecoded(c, identOk))
                    {
                        Assert.Equal(c.Str("name"), identName);
                    }
                    break;

                case "login_request":
                    VectorChecks.AssertBuilt(c, SessionCodec.BuildLoginRequest(c.Str("user"), c.Str("password")));
                    break;

                case "login_result":
                    Assert.Equal(c.Raw("error"), ErrorName(SessionCodec.ParseLoginResult(VectorChecks.PacketOf(c))));
                    break;

                case "architecture":
                    bool archOk = SessionCodec.TryParseArchitecture(VectorChecks.PacketOf(c), out Architecture? arch, out string? archError);
                    if (VectorChecks.AssertDecoded(c, archOk))
                    {
                        Assert.Null(archError);
                        Assert.Equal(c.Raw("counts"), string.Join(",", arch!.Lists.Select(l => l.Count.ToString())));
                        Assert.Equal(c.Raw("shard_ids"), VectorChecks.Join(arch.Shards.Select(s => VectorChecks.Hex4(s.Id))));
                        Assert.Equal(c.Raw("shard_users"), VectorChecks.Join(arch.Shards.Select(s => VectorChecks.Hex4(s.Users))));
                        if (c.Has("servers"))
                        {
                            Assert.Equal(c.Raw("shard_names"), VectorChecks.Join(arch.Shards.Select(s => System.Text.Encoding.ASCII.GetString(s.Name))));
                            Assert.Equal(c.Raw("shard_max_users"), VectorChecks.Join(arch.Shards.Select(s => VectorChecks.Hex4(s.MaxUsers))));
                            Assert.Equal(c.Raw("shard_managers"), VectorChecks.Join(arch.Shards.Select(s => VectorChecks.Hex4(s.ShardManagerId))));
                            Assert.Equal(c.Raw("servers"), VectorChecks.Join(arch.Servers.Select(s => VectorChecks.Hex4(s.Id) + ":" + s.Program + ":" +
                                VectorChecks.Hex4(s.ShardId) + ":" + VectorChecks.Hex4(s.CertifierId) + ":" + VectorChecks.Hex4(s.Port) + ":" + s.State.ToString("x8"))));
                        }
                    }
                    else
                    {
                        Assert.NotNull(archError);
                    }
                    break;

                case "user_poll":
                    bool pollOk = SessionCodec.TryParseUserPoll(VectorChecks.PacketOf(c), out UserPoll? poll, out string? pollError);
                    if (VectorChecks.AssertDecoded(c, pollOk))
                    {
                        Assert.Null(pollError);
                        Assert.Equal(c.Num("b0_u8"), (uint)poll!.B0);
                        Assert.Equal(c.Num("total_u32"), poll.Total);
                        Assert.Equal(c.Num("second_u32"), poll.Second);
                        Assert.Equal(c.Num("third_u32"), poll.Third);
                        Assert.Equal(c.Raw("shards"), VectorChecks.Join(poll.Shards.Select(s => VectorChecks.Hex4(s.Id) + ":" + VectorChecks.Hex4(s.Users))));
                    }
                    else
                    {
                        Assert.NotNull(pollError);
                    }
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static string ErrorName(LoginError error)
        {
            switch (error)
            {
                case LoginError.None: return "ok";
                case LoginError.Version: return "version";
                case LoginError.BadCredentials: return "bad_credentials";
                case LoginError.DbError: return "db_error";
                case LoginError.AccessDenied: return "access_denied";
                case LoginError.Timeout: return "timeout";
                default: return "transport";
            }
        }
    }
}

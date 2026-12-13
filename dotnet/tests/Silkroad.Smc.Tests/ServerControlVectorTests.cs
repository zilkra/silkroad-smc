using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Silkroad.Net;
using Silkroad.Smc.Plugins.ServerControl;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/server_control.txt.</summary>
    public class ServerControlVectorTests
    {
        private const string File = "server_control.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 111);
        }

        [Fact]
        public void TheServiceTypeBytesAreTheLiteralsOfTheConsoleMenu()
        {
            // ServerControl.dll sends 0 for Operating, 1 for Examine and 2 for Hidden.
            Assert.Equal(0, ServerControlCodec.TypeOperating);
            Assert.Equal(1, ServerControlCodec.TypeExamine);
            Assert.Equal(2, ServerControlCodec.TypeHidden);
            Assert.Equal(new byte[] { 0x07, 0x00, 0x02 }, ServerControlCodec.BuildServiceTypeChange(7, ServerControlCodec.TypeHidden).Body);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "request":
                    VectorChecks.AssertBuilt(c, Built(c));
                    break;

                case "raw_answer":
                    RawAnswer? raw;
                    string? rawError;
                    bool rawOk;
                    switch (c.Raw("message"))
                    {
                        case "topology_push":
                            rawOk = ServerControlCodec.TryParseTopologyPush(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "faculty":
                            rawOk = ServerControlCodec.TryParseFacultyAnswer(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "launch":
                            rawOk = ServerControlCodec.TryParseLaunchAnswer(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "shutdown":
                            rawOk = ServerControlCodec.TryParseShutdownAnswer(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "perf":
                            rawOk = ServerControlCodec.TryParsePerfAnswer(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "service_type":
                            rawOk = ServerControlCodec.TryParseServiceTypeAnswer(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "forced_shutdown":
                            rawOk = ServerControlCodec.TryParseForcedShutdownAnswer(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        default:
                            throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
                    }
                    if (VectorChecks.AssertDecoded(c, rawOk))
                    {
                        Assert.Null(rawError);
                        Assert.Equal(c.Bytes("body"), raw!.Body);
                    }
                    else
                    {
                        Assert.NotNull(rawError);
                    }
                    break;

                case "article_answer":
                    bool articleOk = ServerControlCodec.TryParseArticleAnswer(VectorChecks.PacketOf(c), out ArticleAnswer? article, out string? articleError);
                    if (VectorChecks.AssertDecoded(c, articleOk))
                    {
                        Assert.Null(articleError);
                        Assert.Equal(c.Num("node_u16"), (uint)article!.NodeId);
                        Assert.Equal(c.Num("result_u8"), (uint)article.Result);
                    }
                    else
                    {
                        Assert.NotNull(articleError);
                    }
                    break;

                case "service_answer":
                    bool serviceOk = ServerControlCodec.TryParseServiceAnswer(VectorChecks.PacketOf(c), out ServiceAnswer? service, out string? serviceError);
                    if (VectorChecks.AssertDecoded(c, serviceOk))
                    {
                        Assert.Null(serviceError);
                        Assert.Equal(c.Num("first_u8"), (uint)service!.First);
                        Assert.Equal(c.Num("second_u8"), (uint)service.Second);
                        Assert.Equal(c.Num("third_u8"), (uint)service.Third);
                        Assert.Equal(c.Num("node_u16"), (uint)service.NodeId);
                    }
                    else
                    {
                        Assert.NotNull(serviceError);
                    }
                    break;

                case "shard_data":
                    bool dataOk = ServerControlCodec.TryParseShardDataAnswer(VectorChecks.PacketOf(c), out ShardDataAnswer? data, out string? dataError);
                    if (VectorChecks.AssertDecoded(c, dataOk))
                    {
                        Assert.Null(dataError);
                        Assert.Equal(c.Num("result_u8"), (uint)data!.Result);
                        Assert.Equal(c.Num("shard_u16"), (uint)data.ShardId);
                        Assert.Equal(c.Num("mode_u8"), (uint)data.Mode);
                        Assert.Equal(c.Flag("has_value"), data.HasValue);
                        Assert.Equal(c.Bytes("name"), data.Name);
                        Assert.Equal(c.Num("max_user_u16"), (uint)data.MaxUser);
                        Assert.Equal(c.Flag("failed"), data.Failed);
                    }
                    else
                    {
                        Assert.NotNull(dataError);
                    }
                    break;

                case "shard_service_list":
                    bool listOk = ServerControlCodec.TryParseShardServiceList(VectorChecks.PacketOf(c), out ShardServiceList? list, out string? listError);
                    if (VectorChecks.AssertDecoded(c, listOk))
                    {
                        Assert.Null(listError);
                        Assert.Equal(c.Num("result_u8"), (uint)list!.Result);
                        Assert.Equal(c.Dec("entries"), list.Entries.Count);
                        for (int i = 0; i < list.Entries.Count; i++)
                        {
                            string e = "e" + i + "_";
                            Assert.Equal(c.Num(e + "shard_u16"), (uint)list.Entries[i].ShardId);
                            Assert.Equal(c.Num(e + "type_u8"), (uint)list.Entries[i].ServiceType);
                        }
                        Assert.Equal(c.Flag("failed"), list.Failed);
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "franchise":
                    bool franchiseOk = ServerControlCodec.TryParseFranchiseAnswer(VectorChecks.PacketOf(c), out FranchiseAnswer? franchise, out string? franchiseError);
                    if (VectorChecks.AssertDecoded(c, franchiseOk))
                    {
                        Assert.Null(franchiseError);
                        Assert.Equal(c.Num("result_u8"), (uint)franchise!.Result);
                        Assert.Equal(c.Num("count_u32"), franchise.Count);
                        Assert.Equal(c.Flag("ok"), franchise.Ok);
                    }
                    else
                    {
                        Assert.NotNull(franchiseError);
                    }
                    break;

                case "suspect_user":
                    bool suspectOk = ServerControlCodec.TryParseSuspectUserAnswer(VectorChecks.PacketOf(c), out SuspectUserAnswer? suspect, out string? suspectError);
                    if (VectorChecks.AssertDecoded(c, suspectOk))
                    {
                        Assert.Null(suspectError);
                        Assert.Equal(c.Num("result_u32"), suspect!.Result);
                        Assert.Equal(c.Num("shard_u16"), (uint)suspect.ShardId);
                        Assert.Equal(c.Num("command_u32"), suspect.Command);
                        Assert.Equal(c.Num("count_u32"), suspect.Count);
                        Assert.Equal(c.Raw("jids"), VectorChecks.Join(suspect.Jids.Select(j => j.ToString("x8", CultureInfo.InvariantCulture))));
                        Assert.Equal(c.Flag("truncated"), suspect.Truncated);
                        Assert.Equal(c.Flag("failed"), suspect.Failed);
                    }
                    else
                    {
                        Assert.NotNull(suspectError);
                    }
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static Packet Built(VectorCase c)
        {
            switch (c.Raw("message"))
            {
                case "faculty_poll":
                    return ServerControlCodec.BuildFacultyPoll((ushort)c.Num("node_u16"));
                case "launch":
                    return ServerControlCodec.BuildLaunchRequest((ushort)c.Num("node_u16"));
                case "shutdown":
                    return ServerControlCodec.BuildShutdownRequest((ushort)c.Num("node_u16"), c.Flag("forced"));
                case "service_start_stop":
                    return ServerControlCodec.BuildServiceStartStop(c.Flag("start"), (ushort)c.Num("node_u16"));
                case "perf_poll":
                    return ServerControlCodec.BuildPerfPoll((ushort)c.Num("node_u16"));
                case "shard_name":
                    return ServerControlCodec.BuildShardNameChange((ushort)c.Num("shard_u16"), c.Str("name"));
                case "shard_max_user":
                    return ServerControlCodec.BuildShardMaxUser((ushort)c.Num("shard_u16"), (ushort)c.Num("max_user_u16"));
                case "service_type":
                    return ServerControlCodec.BuildServiceTypeChange((ushort)c.Num("shard_u16"), (byte)c.Num("type_u8"));
                case "shard_service_list":
                    return ServerControlCodec.BuildShardServiceListRequest();
                case "refresh_article":
                    return ServerControlCodec.BuildRefreshArticle();
                case "refresh_franchise":
                    return ServerControlCodec.BuildRefreshFranchiseIp();
                case "suspect_user":
                    return ServerControlCodec.BuildSuspectUserRequest(c.Num("command_u32"), U32List(c, "jids"));
                default:
                    throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
            }
        }

        private static uint[] U32List(VectorCase c, string key)
        {
            string raw = c.Raw(key);
            if (raw == "-")
            {
                return Array.Empty<uint>();
            }
            string[] parts = raw.Split(',');
            uint[] values = new uint[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                values[i] = Convert.ToUInt32(parts[i], 16);
            }
            return values;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Text;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrUserPunishment;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/sr_user_punishment.txt.</summary>
    public class SrUserPunishmentVectorTests
    {
        private const string File = "sr_user_punishment.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 84);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "change":
                    PunishmentChange change = new PunishmentChange
                    {
                        Job = (byte)c.Num("job_u8"),
                        SerialNo = c.Num("serial_u32"),
                        UserJid = c.Num("jid_u32"),
                        BlockType = (byte)c.Num("block_u8"),
                        TemplateText = Text(c, "template"),
                        ShardId = (ushort)c.Num("shard_u16"),
                        Text1 = Text(c, "text1"),
                        Text2 = Text(c, "text2"),
                        Text3 = Text(c, "text3"),
                        Text4 = Text(c, "text4"),
                        Text5 = Text(c, "text5"),
                        Dates = new[] { c.Bytes("date1"), c.Bytes("date2"), c.Bytes("date3"), c.Bytes("date4") }
                    };
                    VectorChecks.AssertBuilt(c, SrUserPunishmentCodec.BuildPunishmentChange(change));
                    break;

                case "query":
                    VectorChecks.AssertBuilt(c, SrUserPunishmentCodec.BuildPunishmentQuery(c.Str("user_id")));
                    break;

                case "user_list_query":
                    VectorChecks.AssertBuilt(c, SrUserPunishmentCodec.BuildUserListQuery((byte)c.Num("flag_u8"), c.Str("query")));
                    break;

                case "massive":
                    Packet inner = new Packet { Opcode = (ushort)c.Num("inner_opcode_u16") };
                    if (c.Has("inner_body"))
                    {
                        inner.Body = c.Bytes("inner_body");
                    }
                    else
                    {
                        byte fill = (byte)c.Num("fill_u8");
                        inner.Body = new byte[c.Dec("size")];
                        for (int i = 0; i < inner.Body.Length; i++)
                        {
                            inner.Body[i] = fill;
                        }
                    }
                    IReadOnlyList<Packet> frames = SrUserPunishmentCodec.MassiveFrames(inner);
                    Assert.Equal(c.Dec("frames"), frames.Count);
                    for (int i = 0; i < frames.Count; i++)
                    {
                        string p = "f" + i + "_";
                        Assert.Equal((ushort)c.Num(p + "opcode_u16"), frames[i].Opcode);
                        Assert.Equal(c.Bytes(p + "body"), frames[i].Body);
                    }
                    break;

                case "punishment_list":
                    bool listOk = SrUserPunishmentCodec.TryParsePunishmentList(VectorChecks.PacketOf(c), out PunishmentListResult? list, out string? listError);
                    if (VectorChecks.AssertDecoded(c, listOk))
                    {
                        Assert.Null(listError);
                        Assert.Equal(c.Num("result_u8"), (uint)list!.Result);
                        Assert.Equal(c.Num("user_jid_u32"), list.UserJid);
                        for (int i = 0; i < list.Text.Count; i++)
                        {
                            Assert.Equal(c.Bytes("text" + (i + 1)), list.Text[i]);
                        }
                        Assert.Equal(c.Dec("records"), list.Records.Count);
                        for (int i = 0; i < list.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            PunishmentRecord record = list.Records[i];
                            Assert.Equal(c.Num(p + "status_u8"), (uint)record.Status);
                            Assert.Equal(c.Num(p + "serial_u32"), record.SerialNo);
                            Assert.Equal(c.Num(p + "jid_u32"), record.UserJid);
                            Assert.Equal(c.Num(p + "block_u8"), (uint)record.BlockType);
                            Assert.Equal(c.Bytes(p + "executor"), record.Executor);
                            Assert.Equal(c.Num(p + "shard_u16"), (uint)record.ShardId);
                            Assert.Equal(c.Bytes(p + "char_name"), record.CharName);
                            Assert.Equal(c.Bytes(p + "char_info"), record.CharInfo);
                            Assert.Equal(c.Bytes(p + "pos_info"), record.PosInfo);
                            Assert.Equal(c.Bytes(p + "guide"), record.Guide);
                            Assert.Equal(c.Bytes(p + "description"), record.Description);
                            for (int d = 0; d < 4; d++)
                            {
                                Assert.Equal(c.Bytes(p + "date" + (d + 1)), record.Dates[d]);
                            }
                            Assert.Equal(c.Bytes(p + "raw"), record.Raw);
                        }
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "punishment_result":
                    bool resultOk = SrUserPunishmentCodec.TryParsePunishmentResult(VectorChecks.PacketOf(c), out PunishmentResult? result, out string? resultError);
                    if (VectorChecks.AssertDecoded(c, resultOk))
                    {
                        Assert.Null(resultError);
                        Assert.Equal(c.Num("a_u8"), (uint)result!.A);
                        Assert.Equal(c.Num("b_u8"), (uint)result.B);
                        Assert.Equal(c.Flag("has_reason"), result.HasReason);
                        Assert.Equal(c.Num("reason_u8"), (uint)result.Reason);
                    }
                    else
                    {
                        Assert.NotNull(resultError);
                    }
                    break;

                case "user_list_page":
                    bool pageOk = SrUserPunishmentCodec.TryParseUserListPage(VectorChecks.PacketOf(c), out PunishmentUserListResult? page, out string? pageError);
                    if (VectorChecks.AssertDecoded(c, pageOk))
                    {
                        Assert.Null(pageError);
                        Assert.Equal(c.Num("status_u8"), (uint)page!.Status);
                        Assert.Equal(c.Dec("rows"), page.Rows.Count);
                        for (int i = 0; i < page.Rows.Count; i++)
                        {
                            string p = "r" + i + "_";
                            Assert.Equal(Text(c, p + "user_id"), page.Rows[i].UserId);
                            Assert.Equal(c.Num(p + "block_u8"), (uint)page.Rows[i].BlockState);
                            Assert.Equal(c.Bytes(p + "raw"), page.Rows[i].Raw);
                        }
                    }
                    else
                    {
                        Assert.NotNull(pageError);
                    }
                    break;

                case "date16":
                    byte[] date = SrUserPunishmentCodec.MakeDate16(
                        (ushort)c.Num("year_u16"), (ushort)c.Num("month_u16"), (ushort)c.Num("day_u16"),
                        (ushort)c.Num("hour_u16"), (ushort)c.Num("minute_u16"), (ushort)c.Num("second_u16"));
                    Assert.Equal(c.Bytes("body"), date);
                    break;

                case "lift":
                    byte[][] dates = new[] { c.Bytes("date1"), c.Bytes("date2"), c.Bytes("date3"), c.Bytes("date4") };
                    PunishmentRecord liftRecord = new PunishmentRecord(
                        0, Array.Empty<byte>(), c.Num("serial_u32"), c.Num("jid_u32"), (byte)c.Num("block_u8"),
                        Text(c, "executor"), (ushort)c.Num("shard_u16"), Text(c, "char_name"), Text(c, "char_info"),
                        Text(c, "pos_info"), Text(c, "guide"), Text(c, "description"), dates);
                    VectorChecks.AssertBuilt(c, SrUserPunishmentCodec.BuildPunishmentChange(
                        SrUserPunishmentCodec.BuildLiftChange(liftRecord, c.Bytes("now"))));
                    break;

                case "user_list_json":
                    List<UserListRow> rows = new List<UserListRow>();
                    for (int i = 0; i < c.Dec("rows"); i++)
                    {
                        string p = "r" + i + "_";
                        rows.Add(new UserListRow(Text(c, p + "user_id"), (byte)c.Num(p + "block_u8"), c.Bytes(p + "raw")));
                    }
                    PunishmentUserListResult jsonResult = new PunishmentUserListResult((byte)c.Num("status_u8"), rows);
                    Assert.Equal(c.Raw("json"), SrUserPunishmentCodec.UserListJson(jsonResult));
                    break;

                case "reason_text":
                    Assert.Equal(c.Str("text"), SrUserPunishmentCodec.PunishmentReasonText((byte)c.Num("reason_u8")));
                    break;

                case "job_text":
                    Assert.Equal(c.Str("text"), SrUserPunishmentCodec.PunishmentJobText((byte)c.Num("job_u8")));
                    break;

                case "status_text":
                    Assert.Equal(c.Str("text"), SrUserPunishmentCodec.PunishmentStatusText((byte)c.Num("status_u8")));
                    break;

                case "constant":
                    Assert.Equal(c.Num("value_u32"), Constant(c.Raw("name")));
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static byte[] Text(VectorCase c, string key) => Encoding.UTF8.GetBytes(c.Str(key));

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "inner_punishment_change": return SrUserPunishmentCodec.OpInnerPunishmentChange;
                case "punishment_query": return SrUserPunishmentCodec.OpPunishmentQuery;
                case "user_list_query_op": return SrUserPunishmentCodec.OpUserListQuery;
                case "punishment_list": return SrUserPunishmentCodec.OpPunishmentList;
                case "punishment_result": return SrUserPunishmentCodec.OpPunishmentResult;
                case "user_list_page": return SrUserPunishmentCodec.OpUserListPage;
                case "list_ok": return SrUserPunishmentCodec.PunishmentListOk;
                case "no_user_jid": return SrUserPunishmentCodec.PunishmentNoUserJid;
                case "job_done": return SrUserPunishmentCodec.PunishmentJobDone;
                case "job_register": return SrUserPunishmentCodec.PunishmentJobRegister;
                case "job_update": return SrUserPunishmentCodec.PunishmentJobUpdate;
                case "page_check": return SrUserPunishmentCodec.UserListPageCheck;
                case "record_bytes": return SrUserPunishmentCodec.PunishmentRecordBytes;
                case "user_list_record_bytes": return SrUserPunishmentCodec.UserListRecordBytes;
                case "max_user_id_bytes": return SrUserPunishmentCodec.MaxUserIdBytes;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}

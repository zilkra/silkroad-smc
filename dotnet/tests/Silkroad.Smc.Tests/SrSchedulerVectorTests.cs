using System;
using System.Collections.Generic;
using System.Text;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrScheduler;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/sr_scheduler.txt.</summary>
    public class SrSchedulerVectorTests
    {
        private const string File = "sr_scheduler.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 67);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "create":
                    VectorChecks.AssertBuilt(c, SrSchedulerCodec.BuildScheduleCreate(new ScheduleCreateRequest
                    {
                        Field1 = c.Num("field1_u32"),
                        DefineIndex = c.Num("define_index_u32"),
                        Field3 = c.Num("field3_u32"),
                        Field4 = c.Num("field4_u32")
                    }));
                    break;

                case "update":
                    VectorChecks.AssertBuilt(c, SrSchedulerCodec.BuildScheduleUpdate(new ScheduleUpdateRequest
                    {
                        Field1 = (byte)c.Num("field1_u8"),
                        Field2 = c.Num("field2_u32"),
                        ScheduleIndex = c.Num("schedule_index_u32"),
                        Field4 = c.Num("field4_u32")
                    }));
                    break;

                case "list":
                    VectorChecks.AssertBuilt(c, SrSchedulerCodec.BuildScheduleList(c.Num("define_index_u32")));
                    break;

                case "log_request":
                    VectorChecks.AssertBuilt(c, SrSchedulerCodec.BuildScheduleLog(c.Str("begin"), c.Str("end")));
                    break;

                case "define_list":
                    bool defineOk = SrSchedulerCodec.TryParseDefineList(VectorChecks.PacketOf(c), out DefineListResult? defines, out string? defineError);
                    if (VectorChecks.AssertDecoded(c, defineOk))
                    {
                        Assert.Null(defineError);
                        Assert.Equal(c.Num("result_u8"), (uint)defines!.Result);
                        Assert.Equal(c.Num("count_u32"), defines.Count);
                        Assert.Equal(c.Dec("rows"), defines.Rows.Count);
                        for (int i = 0; i < defines.Rows.Count; i++)
                        {
                            string p = "r" + i + "_";
                            Assert.Equal(c.Num(p + "index_u32"), defines.Rows[i].Index);
                            Assert.Equal(c.Bytes(p + "name"), defines.Rows[i].Name);
                            Assert.Equal(c.Bytes(p + "description"), defines.Rows[i].Description);
                        }
                    }
                    else
                    {
                        Assert.NotNull(defineError);
                    }
                    break;

                case "schedule_list":
                    bool listOk = SrSchedulerCodec.TryParseScheduleList(VectorChecks.PacketOf(c), out ScheduleListResult? list, out string? listError);
                    if (VectorChecks.AssertDecoded(c, listOk))
                    {
                        Assert.Null(listError);
                        Assert.Equal(c.Num("field1_u8"), (uint)list!.Field1);
                        Assert.Equal(c.Num("field2_u8"), (uint)list.Field2);
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "action_result":
                    bool actionOk = SrSchedulerCodec.TryParseActionResult(VectorChecks.PacketOf(c), out RawResult? action, out string? actionError);
                    if (VectorChecks.AssertDecoded(c, actionOk))
                    {
                        Assert.Null(actionError);
                        Assert.Equal(c.Bytes("body_hex"), action!.Body);
                    }
                    else
                    {
                        Assert.NotNull(actionError);
                    }
                    break;

                case "log_list":
                    bool logOk = SrSchedulerCodec.TryParseLogList(VectorChecks.PacketOf(c), out LogResult? log, out string? logError);
                    if (VectorChecks.AssertDecoded(c, logOk))
                    {
                        Assert.Null(logError);
                        Assert.Equal(c.Num("result_u8"), (uint)log!.Result);
                        Assert.Equal(c.Dec("rows"), log.Rows.Count);
                        for (int i = 0; i < log.Rows.Count; i++)
                        {
                            string p = "r" + i + "_";
                            LogRow row = log.Rows[i];
                            Assert.Equal(c.Num(p + "log_index_u32"), row.LogIndex);
                            Assert.Equal(c.Bytes(p + "server_type"), row.ServerType);
                            Assert.Equal(c.Num(p + "server_body_u32"), row.ServerBodyId);
                            Assert.Equal(c.Bytes(p + "define_name"), row.DefineName);
                            Assert.Equal(c.Num(p + "schedule_index_u32"), row.ScheduleIndex);
                            Assert.Equal(c.Bytes(p + "occurrence_type"), row.OccurrenceType);
                            Assert.Equal(c.Bytes(p + "occurrence_time"), row.OccurrenceTime);
                        }
                    }
                    else
                    {
                        Assert.NotNull(logError);
                    }
                    break;

                case "relay_error":
                    bool relayOk = SrSchedulerCodec.TryParseRelayError(VectorChecks.PacketOf(c), out RelayError? relay, out string? relayError);
                    if (VectorChecks.AssertDecoded(c, relayOk))
                    {
                        Assert.Null(relayError);
                        Assert.Equal(c.Num("body_id_u16"), (uint)relay!.BodyId);
                        Assert.Equal(c.Num("inner_opcode_u16"), (uint)relay.Opcode);
                    }
                    else
                    {
                        Assert.NotNull(relayError);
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
                case "op_schedule_create": return SrSchedulerCodec.OpScheduleCreate;
                case "op_schedule_list": return SrSchedulerCodec.OpScheduleList;
                case "op_schedule_update": return SrSchedulerCodec.OpScheduleUpdate;
                case "op_schedule_log": return SrSchedulerCodec.OpScheduleLog;
                case "op_define_list_result": return SrSchedulerCodec.OpDefineListResult;
                case "op_schedule_list_result": return SrSchedulerCodec.OpScheduleListResult;
                case "op_action_result": return SrSchedulerCodec.OpActionResult;
                case "op_log_result": return SrSchedulerCodec.OpLogResult;
                case "op_relay_error": return SrSchedulerCodec.OpRelayError;
                case "define_name_bytes": return (uint)SrSchedulerCodec.DefineNameBytes;
                case "define_desc_bytes": return (uint)SrSchedulerCodec.DefineDescBytes;
                case "occurrence_time_bytes": return (uint)SrSchedulerCodec.OccurrenceTimeBytes;
                case "log_rows_follow": return SrSchedulerCodec.LogRowsFollow;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}

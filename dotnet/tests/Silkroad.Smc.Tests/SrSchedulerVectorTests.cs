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
            Assert.True(VectorFile.Load(File).Count >= 96);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "define_list_request":
                    VectorChecks.AssertBuilt(c, SrSchedulerCodec.BuildScheduleDefineList());
                    break;

                case "create":
                    VectorChecks.AssertBuilt(c, SrSchedulerCodec.BuildScheduleCreate(c.Num("argument_define_index_u32"), RecordOf(c, "")));
                    break;

                case "delete":
                    VectorChecks.AssertBuilt(c, SrSchedulerCodec.BuildScheduleDelete(c.Num("define_index_u32"), c.Num("schedule_index_u32")));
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
                        Assert.Equal(c.Num("server_time_u32"), defines.ServerTime);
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
                        Assert.Equal(c.Num("result_u8"), (uint)list!.Result);
                        Assert.Equal(c.Dec("rows"), list.Rows.Count);
                        for (int i = 0; i < list.Rows.Count; i++)
                        {
                            AssertRecord(c, "r" + i + "_", list.Rows[i]);
                        }
                    }
                    else
                    {
                        Assert.NotNull(listError);
                    }
                    break;

                case "action_answer":
                    bool answerOk = SrSchedulerCodec.TryParseActionAnswer(VectorChecks.PacketOf(c), out ActionAnswer? answer, out string? answerError);
                    if (VectorChecks.AssertDecoded(c, answerOk))
                    {
                        Assert.Null(answerError);
                        Assert.Equal(c.Num("result_u8"), (uint)answer!.Result);
                        Assert.Equal(c.Num("action_u8"), (uint)answer.Action);
                        Assert.Equal(c.Num("define_index_u32"), answer.DefineIndex);
                        Assert.Equal(c.Num("schedule_index_u32"), answer.ScheduleIndex);
                        AssertRecord(c, "rec_", answer.Record);
                    }
                    else
                    {
                        Assert.NotNull(answerError);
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
                            if (c.Has(p + "occurrence_text"))
                            {
                                Assert.Equal(c.Raw(p + "occurrence_text"), ScheduleTime.FromBytes(row.OccurrenceTime)!.ToString());
                            }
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


        // "Y-M-D h:m:s" of a vector field, zero reserved bytes.
        private static ScheduleTime TimeOf(VectorCase c, string key)
        {
            string[] parts = c.Raw(key).Split('-', ' ', ':');
            Assert.Equal(6, parts.Length);
            return new ScheduleTime
            {
                Year = ushort.Parse(parts[0], System.Globalization.CultureInfo.InvariantCulture),
                Month = ushort.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture),
                Day = ushort.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture),
                Hour = ushort.Parse(parts[3], System.Globalization.CultureInfo.InvariantCulture),
                Minute = ushort.Parse(parts[4], System.Globalization.CultureInfo.InvariantCulture),
                Second = ushort.Parse(parts[5], System.Globalization.CultureInfo.InvariantCulture)
            };
        }

        // The record described by the fields of a case with the given prefix (see the header of sr_scheduler.txt).
        private static ScheduleRecord RecordOf(VectorCase c, string p)
        {
            ScheduleRecord r = new ScheduleRecord
            {
                ScheduleIndex = c.Num(p + "schedule_index_u32"),
                DefineIndex = c.Num(p + "define_index_u32"),
                Start = TimeOf(c, p + "start"),
                End = TimeOf(c, p + "end"),
                Type = c.Num(p + "type_u32"),
                TypeData = c.Num(p + "type_data_u32"),
                DayOfWeek = (byte)c.Num(p + "day_of_week_u8"),
                Day = (byte)c.Num(p + "day_u8"),
                Week = (byte)c.Num(p + "week_u8"),
                Month = (byte)c.Num(p + "month_u8"),
                StartHour = (byte)c.Num(p + "start_hour_u8"),
                StartMinute = (byte)c.Num(p + "start_minute_u8"),
                StartSecond = (byte)c.Num(p + "start_second_u8"),
                DurationSeconds = c.Num(p + "duration_u32"),
                RepeatMinutes = c.Num(p + "repeat_u32"),
                ActiveMinutes = c.Num(p + "active_u32")
            };
            Assert.True(r.SetParam(c.Str(p + "param")));
            Assert.True(r.SetDescription(c.Str(p + "description")));
            return r;
        }

        private static void AssertRecord(VectorCase c, string p, ScheduleRecord got)
        {
            ScheduleRecord want = RecordOf(c, p);
            Assert.Equal(want.ScheduleIndex, got.ScheduleIndex);
            Assert.Equal(want.DefineIndex, got.DefineIndex);
            Assert.Equal(want.Start.ToString(), got.Start.ToString());
            Assert.Equal(0u, got.Start.Reserved);
            Assert.Equal(want.End.ToString(), got.End.ToString());
            Assert.Equal(0u, got.End.Reserved);
            Assert.Equal(want.Type, got.Type);
            Assert.Equal(want.TypeData, got.TypeData);
            Assert.Equal(want.DayOfWeek, got.DayOfWeek);
            Assert.Equal(want.Day, got.Day);
            Assert.Equal(want.Week, got.Week);
            Assert.Equal(want.Month, got.Month);
            Assert.Equal(want.StartHour, got.StartHour);
            Assert.Equal(want.StartMinute, got.StartMinute);
            Assert.Equal(want.StartSecond, got.StartSecond);
            Assert.Equal(want.DurationSeconds, got.DurationSeconds);
            Assert.Equal(want.RepeatMinutes, got.RepeatMinutes);
            Assert.Equal(want.ActiveMinutes, got.ActiveMinutes);
            Assert.Equal(want.ParamBytesUpToNul(), got.ParamBytesUpToNul());
            Assert.Equal(want.DescriptionBytesUpToNul(), got.DescriptionBytesUpToNul());
        }

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "op_define_list": return SrSchedulerCodec.OpDefineList;
                case "op_schedule_list": return SrSchedulerCodec.OpScheduleList;
                case "op_schedule_action": return SrSchedulerCodec.OpScheduleAction;
                case "schedule_record_bytes": return (uint)SrSchedulerCodec.ScheduleRecordBytes;
                case "action_create": return SrSchedulerCodec.ActionCreate;
                case "action_delete": return SrSchedulerCodec.ActionDelete;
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

using System;
using System.Collections.Generic;
using System.Globalization;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrUserLog;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/sr_user_log.txt.</summary>
    public class SrUserLogVectorTests
    {
        private const string File = "sr_user_log.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 241);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "cash_query":
                    VectorChecks.AssertBuilt(c, SrUserLogCodec.BuildCashLogQuery(
                        c.Str("text1"), c.Str("text2"), c.Str("text3")));
                    break;

                case "game_query":
                    VectorChecks.AssertBuilt(c, SrUserLogCodec.BuildGameLogQuery(new GameLogQuery
                    {
                        SelectorA = (byte)c.Num("selector_a_u8"),
                        SelectorB = (byte)c.Num("selector_b_u8"),
                        Text1 = Text(c, "text1"),
                        Text2 = Text(c, "text2"),
                        Text3 = Text(c, "text3"),
                        Text4 = Text(c, "text4"),
                        HasMarker = c.Flag("has_marker"),
                        HasLimit = c.Flag("has_limit"),
                        Limit = c.Num("limit_u32")
                    }));
                    break;

                case "event_query":
                    VectorChecks.AssertBuilt(c, SrUserLogCodec.BuildServerEventLogQuery(
                        c.Num("field1_u32"), c.Num("field2_u32"), (byte)c.Num("field3_u8"),
                        c.Str("text1"), c.Str("text2")));
                    break;

                case "siege_query":
                    VectorChecks.AssertBuilt(c, SrUserLogCodec.BuildSiegeLogQuery(
                        c.Num("fortress_u32"), (byte)c.Num("category_u8"), c.Str("from"), c.Str("to")));
                    break;

                case "smlog_query":
                    VectorChecks.AssertBuilt(c, SrUserLogCodec.BuildSmLogQuery(
                        c.Str("user_id"), (byte)c.Num("category_u8"), c.Str("begin"), c.Str("end")));
                    break;

                case "cash_log":
                    bool cashOk = SrUserLogCodec.TryParseCashLog(VectorChecks.PacketOf(c), out CashLogResult? cash, out string? cashError);
                    if (VectorChecks.AssertDecoded(c, cashOk))
                    {
                        Assert.Null(cashError);
                        Assert.Equal(c.Num("result_u8"), (uint)cash!.Result);
                        Assert.Equal(c.Dec("records"), cash.Records.Count);
                        for (int i = 0; i < cash.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            for (int d = 0; d < 5; d++)
                            {
                                Assert.Equal(c.Num(p + "date" + (d + 1) + "_u16"), (uint)cash.Records[i].Date[d]);
                            }
                            Assert.Equal(c.Bytes(p + "raw"), cash.Records[i].Raw);
                        }
                    }
                    else
                    {
                        Assert.NotNull(cashError);
                    }
                    break;

                case "game_log":
                    bool gameOk = SrUserLogCodec.TryParseGameLog(VectorChecks.PacketOf(c), out GameLogResult? game, out string? gameError);
                    if (VectorChecks.AssertDecoded(c, gameOk))
                    {
                        Assert.Null(gameError);
                        Assert.Equal(c.Num("result_u8"), (uint)game!.Result);
                        Assert.Equal(c.Num("extra_u8"), (uint)game.Extra);
                        Assert.Equal(c.Num("type_u8"), (uint)game.Type);
                        Assert.Equal(c.Num("unused_u8"), (uint)game.Unused);
                        Assert.Equal(c.Num("count_u16"), (uint)game.Count);
                        Assert.Equal(c.Dec("records"), game.Records.Count);
                        for (int i = 0; i < game.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            GameLogRecord record = game.Records[i];
                            Assert.Equal(c.Num(p + "type_u8"), (uint)record.Type);
                            Assert.Equal(c.Bytes(p + "head"), record.Head);
                            Assert.Equal(c.Bytes(p + "text1"), record.Text1);
                            Assert.Equal(c.Bytes(p + "text2"), record.Text2);
                            Assert.Equal(c.Bytes(p + "tail"), record.Tail);
                        }
                        Assert.Equal(c.Flag("has_tail"), game.HasTail);
                        Assert.Equal(c.Bytes("tail"), game.Tail);
                    }
                    else
                    {
                        Assert.NotNull(gameError);
                    }
                    break;

                case "event_log":
                    bool eventOk = SrUserLogCodec.TryParseServerEventLog(VectorChecks.PacketOf(c), out ServerEventLogResult? ev, out string? eventError);
                    if (VectorChecks.AssertDecoded(c, eventOk))
                    {
                        Assert.Null(eventError);
                        Assert.Equal(c.Num("result_u8"), (uint)ev!.Result);
                        Assert.Equal(c.Num("extra_u8"), (uint)ev.Extra);
                        Assert.Equal(c.Num("count_u8"), (uint)ev.Count);
                        Assert.Equal(c.Dec("records"), ev.Records.Count);
                        for (int i = 0; i < ev.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            ServerEventLogRecord record = ev.Records[i];
                            Assert.Equal(c.Num(p + "id_u32"), record.Id);
                            Assert.Equal(c.Bytes(p + "data"), record.Data);
                            Assert.Equal(c.Num(p + "server_event_id_u32"), record.ServerEventId);
                            Assert.Equal(c.Num(p + "log_type_u8"), (uint)record.LogType);
                            Assert.Equal(c.Bytes(p + "text"), record.Text);
                        }
                        Assert.Equal(c.Flag("has_tail"), ev.HasTail);
                        Assert.Equal(c.Bytes("tail"), ev.Tail);
                    }
                    else
                    {
                        Assert.NotNull(eventError);
                    }
                    break;

                case "siege_log":
                    bool siegeOk = SrUserLogCodec.TryParseSiegeLog(VectorChecks.PacketOf(c), out SiegeLogResult? siege, out string? siegeError);
                    if (VectorChecks.AssertDecoded(c, siegeOk))
                    {
                        Assert.Null(siegeError);
                        Assert.Equal(c.Num("result_u8"), (uint)siege!.Result);
                        Assert.Equal(c.Num("extra_u8"), (uint)siege.Extra);
                        Assert.Equal(c.Num("count_u16"), (uint)siege.Count);
                        Assert.Equal(c.Dec("records"), siege.Records.Count);
                        for (int i = 0; i < siege.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            SiegeLogRecord record = siege.Records[i];
                            Assert.Equal(c.Num(p + "fortress_u32"), record.FortressId);
                            Assert.Equal(c.Bytes(p + "data"), record.Data);
                            Assert.Equal(c.Num(p + "event_u8"), (uint)record.Event);
                            Assert.Equal(c.Num(p + "char_u32"), record.CharId);
                            Assert.Equal(c.Num(p + "data1_u32"), record.Data1);
                            Assert.Equal(c.Num(p + "data2_u32"), record.Data2);
                            Assert.Equal(c.Bytes(p + "text"), record.Text);
                        }
                        Assert.Equal(c.Flag("has_tail"), siege.HasTail);
                        Assert.Equal(c.Bytes("tail"), siege.Tail);
                    }
                    else
                    {
                        Assert.NotNull(siegeError);
                    }
                    break;

                case "smlog":
                    bool smOk = SrUserLogCodec.TryParseSmLog(VectorChecks.PacketOf(c), out SmLogResult? sm, out string? smError);
                    if (VectorChecks.AssertDecoded(c, smOk))
                    {
                        Assert.Null(smError);
                        Assert.Equal(c.Num("result_u8"), (uint)sm!.Result);
                        Assert.Equal(c.Dec("records"), sm.Records.Count);
                        for (int i = 0; i < sm.Records.Count; i++)
                        {
                            string p = "r" + i + "_";
                            SmLogRecord record = sm.Records[i];
                            Assert.Equal(c.Num(p + "category_u8"), (uint)record.Category);
                            Assert.Equal(c.Bytes(p + "user_id"), record.UserId);
                            Assert.Equal(c.Bytes(p + "text"), record.Text);
                            Assert.Equal(c.Num(p + "year_u16"), (uint)record.Time.Year);
                            Assert.Equal(c.Num(p + "month_u16"), (uint)record.Time.Month);
                            Assert.Equal(c.Num(p + "day_u16"), (uint)record.Time.Day);
                            Assert.Equal(c.Num(p + "hour_u16"), (uint)record.Time.Hour);
                            Assert.Equal(c.Num(p + "minute_u16"), (uint)record.Time.Minute);
                            Assert.Equal(c.Num(p + "second_u16"), (uint)record.Time.Second);
                            Assert.Equal(c.Num(p + "fraction_ns_u32"), record.Time.FractionNs);
                            Assert.Equal(c.Bytes(p + "raw"), record.Raw);
                        }
                    }
                    else
                    {
                        Assert.NotNull(smError);
                    }
                    break;

                case "relay_error":
                    bool relayOk = SrUserLogCodec.TryParseRelayError(VectorChecks.PacketOf(c), out RelayError? relay, out string? relayError);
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

                case "char_event":
                    GameLogRecord charRecord = new GameLogRecord((byte)c.Num("type_u8"), c.Bytes("head"),
                        Array.Empty<byte>(), Array.Empty<byte>(), Array.Empty<byte>());
                    bool charOk = SrUserLogCodec.DecodeCharEvent(charRecord, out CharEventFields? fields);
                    if (VectorChecks.AssertDecoded(c, charOk))
                    {
                        Assert.Equal(c.Num("year_u16"), (uint)fields!.Time.Year);
                        Assert.Equal(c.Num("month_u16"), (uint)fields.Time.Month);
                        Assert.Equal(c.Num("day_u16"), (uint)fields.Time.Day);
                        Assert.Equal(c.Num("hour_u16"), (uint)fields.Time.Hour);
                        Assert.Equal(c.Num("minute_u16"), (uint)fields.Time.Minute);
                        Assert.Equal(c.Num("second_u16"), (uint)fields.Time.Second);
                        Assert.Equal(c.Num("fraction_ns_u32"), fields.Time.FractionNs);
                        Assert.Equal(c.Num("event_u8"), (uint)fields.EventId);
                        Assert.Equal(c.Num("data1_u32"), fields.Data1);
                        Assert.Equal(c.Num("data2_u32"), fields.Data2);
                    }
                    break;

                case "item_event":
                    GameLogRecord itemRecord = new GameLogRecord((byte)c.Num("type_u8"), c.Bytes("head"),
                        Array.Empty<byte>(), Array.Empty<byte>(), c.Bytes("tail"));
                    bool itemOk = SrUserLogCodec.DecodeItemEvent(itemRecord, out ItemEventFields? item);
                    if (VectorChecks.AssertDecoded(c, itemOk))
                    {
                        Assert.Equal(U64(c, "serial"), item!.Serial);
                        Assert.Equal(c.Num("year_u16"), (uint)item.Time.Year);
                        Assert.Equal(c.Num("month_u16"), (uint)item.Time.Month);
                        Assert.Equal(c.Num("day_u16"), (uint)item.Time.Day);
                        Assert.Equal(c.Num("hour_u16"), (uint)item.Time.Hour);
                        Assert.Equal(c.Num("minute_u16"), (uint)item.Time.Minute);
                        Assert.Equal(c.Num("second_u16"), (uint)item.Time.Second);
                        Assert.Equal(c.Num("fraction_ns_u32"), item.Time.FractionNs);
                        Assert.Equal(c.Num("item_ref_u32"), item.ItemRefId);
                        Assert.Equal(c.Num("data_u32"), item.Data);
                        Assert.Equal(c.Num("target_u8"), (uint)item.TargetStorage);
                        Assert.Equal(c.Num("operation_u8"), (uint)item.Operation);
                        Assert.Equal(c.Num("slot_from_u8"), (uint)item.SlotFrom);
                        Assert.Equal(c.Num("slot_to_u8"), (uint)item.SlotTo);
                        Assert.Equal(U64(c, "gold"), item.Gold);
                    }
                    break;

                case "log_timestamp":
                    LogTimestamp stamp = SrUserLogCodec.DecodeLogTimestamp(c.Bytes("bytes"), unchecked((int)c.Num("offset_u32")));
                    Assert.Equal(c.Num("year_u16"), (uint)stamp.Year);
                    Assert.Equal(c.Num("month_u16"), (uint)stamp.Month);
                    Assert.Equal(c.Num("day_u16"), (uint)stamp.Day);
                    Assert.Equal(c.Num("hour_u16"), (uint)stamp.Hour);
                    Assert.Equal(c.Num("minute_u16"), (uint)stamp.Minute);
                    Assert.Equal(c.Num("second_u16"), (uint)stamp.Second);
                    Assert.Equal(c.Num("fraction_ns_u32"), stamp.FractionNs);
                    break;

                case "constant":
                    Assert.Equal(c.Num("value_u32"), Constant(c.Raw("name")));
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static byte[] Text(VectorCase c, string key) => System.Text.Encoding.UTF8.GetBytes(c.Str(key));

        private static ulong U64(VectorCase c, string key) => ulong.Parse(c.Raw(key), CultureInfo.InvariantCulture);

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "inner_cash_log": return SrUserLogCodec.InnerCashLog;
                case "inner_game_log": return SrUserLogCodec.InnerGameLog;
                case "inner_server_event_log": return SrUserLogCodec.InnerServerEventLog;
                case "inner_siege_log": return SrUserLogCodec.InnerSiegeLog;
                case "sm_log": return SrUserLogCodec.OpSmLog;
                case "game_log_answer": return SrUserLogCodec.OpGameLogAnswer;
                case "cash_log_answer": return SrUserLogCodec.OpCashLogAnswer;
                case "server_event_log_answer": return SrUserLogCodec.OpServerEventLogAnswer;
                case "siege_log_answer": return SrUserLogCodec.OpSiegeLogAnswer;
                case "sm_log_answer": return SrUserLogCodec.OpSmLogAnswer;
                case "relay_error": return SrUserLogCodec.OpRelayError;
                case "query_failed": return SrUserLogCodec.QueryFailed;
                case "cash_record_bytes": return (uint)SrUserLogCodec.CashRecordBytes;
                case "sm_log_record_bytes": return (uint)SrUserLogCodec.SmLogRecordBytes;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}

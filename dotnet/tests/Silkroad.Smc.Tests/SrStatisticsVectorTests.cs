using System;
using System.Collections.Generic;
using System.Text;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrStatistics;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/sr_statistics.txt.</summary>
    public class SrStatisticsVectorTests
    {
        private const string File = "sr_statistics.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 111);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "query":
                    StatisticsQuery query = new StatisticsQuery
                    {
                        Kind = (byte)c.Num("kind_u8"),
                        Distribution = c.Has("distribution_u8") ? (byte)c.Num("distribution_u8") : (byte)0,
                        Resolution = c.Has("resolution_u8") ? (byte)c.Num("resolution_u8") : (byte)0,
                        Date1 = c.Has("date1") ? Encoding.UTF8.GetBytes(c.Str("date1")) : Array.Empty<byte>(),
                        Date2 = c.Has("date2") ? Encoding.UTF8.GetBytes(c.Str("date2")) : Array.Empty<byte>()
                    };
                    VectorChecks.AssertBuilt(c, SrStatisticsCodec.BuildStatisticsQuery(query));
                    break;

                case "report":
                    bool reportOk = SrStatisticsCodec.TryParseReport(VectorChecks.PacketOf(c), out ReportResult? report, out string? reportError);
                    if (VectorChecks.AssertDecoded(c, reportOk))
                    {
                        Assert.Null(reportError);
                        Assert.Equal(c.Num("result_u8"), (uint)report!.Result);
                        Assert.Equal(c.Num("error_code_u8"), (uint)report.ErrorCode);
                        Assert.Equal(c.Flag("has_kind"), report.HasKind);
                        Assert.Equal(c.Num("report_kind_u8"), (uint)report.Kind);
                        Assert.Equal(c.Dec("rows"), report.Rows.Count);
                        for (int i = 0; i < report.Rows.Count; i++)
                        {
                            string p = "r" + i + "_";
                            Assert.Equal(c.Bytes(p + "name"), report.Rows[i].Name);
                            Assert.Equal(c.Bytes(p + "detail"), report.Rows[i].Detail);
                            Assert.Equal(c.Bytes(p + "raw"), report.Rows[i].Bytes);
                        }
                    }
                    else
                    {
                        Assert.NotNull(reportError);
                    }
                    break;

                case "last_logout_row":
                    ReportRow row = ReportRowOf(c.Bytes("raw"));
                    LastLogoutRecord? ll = SrStatisticsCodec.DecodeLastLogout(row);
                    Assert.Equal(c.Raw("result") == "ok", ll != null);
                    if (ll != null)
                    {
                        Assert.Equal(c.Str("begin_time"), ll.BeginTime);
                        Assert.Equal(c.Str("end_time"), ll.EndTime);
                        Assert.Equal(c.Num("begin_level_u8"), (uint)ll.BeginLevel);
                        Assert.Equal(c.Num("end_level_u8"), (uint)ll.EndLevel);
                        Assert.Equal(c.Num("logout_count_u32"), ll.LogoutCount);
                        Assert.Equal(c.Num("total_count_u32"), ll.TotalCount);
                    }
                    break;

                case "error_text":
                    Assert.Equal(c.Str("text"), SrStatisticsCodec.ReportErrorText((byte)c.Num("code_u8")));
                    break;

                case "record_size":
                    Assert.Equal(c.Num("size_u32"), (uint)SrStatisticsCodec.RecordSize((byte)c.Num("record_kind_u8")));
                    break;

                case "relay_error":
                    bool relayOk = SrStatisticsCodec.TryParseRelayError(VectorChecks.PacketOf(c), out RelayError? relay, out string? relayError);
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

        private static ReportRow ReportRowOf(byte[] bytes)
        {
            return new ReportRow(Array.Empty<byte>(), Array.Empty<byte>(), bytes);
        }

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "op_report": return SrStatisticsCodec.OpReport;
                case "op_report_result": return SrStatisticsCodec.OpReportResult;
                case "op_relay_error": return SrStatisticsCodec.OpRelayError;
                case "report_failure": return SrStatisticsCodec.ReportFailure;
                case "kind_gold_amount": return SrStatisticsCodec.KindGoldAmount;
                case "kind_level_distribution": return SrStatisticsCodec.KindLevelDistribution;
                case "kind_char_last_logout": return SrStatisticsCodec.KindCharLastLogout;
                case "kind_level_ranking": return SrStatisticsCodec.KindLevelRanking;
                case "kind_gold_by_level_bound": return SrStatisticsCodec.KindGoldByLevelBound;
                case "kind_guild": return SrStatisticsCodec.KindGuild;
                case "kind_char_gold_ranking": return SrStatisticsCodec.KindCharGoldRanking;
                case "kind_cash_item_ranking": return SrStatisticsCodec.KindCashItemRanking;
                case "kind_char_type_distribution": return SrStatisticsCodec.KindCharTypeDistribution;
                case "kind_user_gold_ranking": return SrStatisticsCodec.KindUserGoldRanking;
                case "kind_current_trijob_rewards": return SrStatisticsCodec.KindCurrentTrijobRewards;
                case "kind_gold_increment_by_trade": return SrStatisticsCodec.KindGoldIncrementByTrade;
                case "kind_training_camp_ranking": return SrStatisticsCodec.KindTrainingCampRanking;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}

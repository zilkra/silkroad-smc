using System;
using System.Collections.Generic;
using System.Text;
using Silkroad.Net;
using Silkroad.Smc.Plugins.Cas;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/cas.txt.</summary>
    public class CasVectorTests
    {
        private const string File = "cas.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 80);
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

                case "relay_error":
                    bool relayOk = CasCodec.TryParseRelayError(VectorChecks.PacketOf(c), out RelayError? relay, out string? relayError);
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

                case "chat_session":
                    bool sessionOk = CasCodec.TryParseChatSessionResult(VectorChecks.PacketOf(c), out ChatSessionResult? session, out string? sessionError);
                    if (VectorChecks.AssertDecoded(c, sessionOk))
                    {
                        Assert.Null(sessionError);
                        Assert.Equal(c.Num("operation_u8"), (uint)session!.Operation);
                        Assert.Equal(c.Num("result_u8"), (uint)session.Result);
                        Assert.Equal(c.Flag("has_tail"), session.HasTail);
                        Assert.Equal(c.Num("id1_u32"), session.Id1);
                        Assert.Equal(c.Num("id2_u32"), session.Id2);
                        Assert.Equal(c.Flag("has_text"), session.HasText);
                        Assert.Equal(c.Bytes("text"), session.Text);
                    }
                    else
                    {
                        Assert.NotNull(sessionError);
                    }
                    break;

                case "item_event":
                    bool eventOk = CasCodec.TryParseItemEvent(VectorChecks.PacketOf(c), out ItemEvent? itemEvent, out string? eventError);
                    if (VectorChecks.AssertDecoded(c, eventOk))
                    {
                        Assert.Null(eventError);
                        Assert.Equal(c.Num("event_u8"), (uint)itemEvent!.Event);
                        Assert.Equal(c.Num("gmcall_id_u32"), itemEvent.GmcallId);
                        Assert.Equal(c.Flag("has_text"), itemEvent.HasText);
                        Assert.Equal(c.Bytes("text"), itemEvent.Text);
                    }
                    else
                    {
                        Assert.NotNull(eventError);
                    }
                    break;

                case "raw_result":
                    RawResult? raw;
                    string? rawError;
                    bool rawOk;
                    switch (c.Raw("message"))
                    {
                        case "list":
                            rawOk = CasCodec.TryParseListResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "statistics":
                            rawOk = CasCodec.TryParseStatisticsResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "chat_log":
                            rawOk = CasCodec.TryParseChatLogResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "search":
                            rawOk = CasCodec.TryParseSearchResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "query_search":
                            rawOk = CasCodec.TryParseQuerySearchResult(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "item_list":
                            rawOk = CasCodec.TryParseItemList(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "char_lookup":
                            rawOk = CasCodec.TryParseCharLookup(VectorChecks.PacketOf(c), out raw, out rawError);
                            break;
                        case "char_lookup_flagged":
                            rawOk = CasCodec.TryParseCharLookupFlagged(VectorChecks.PacketOf(c), out raw, out rawError);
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

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static Packet Built(VectorCase c)
        {
            switch (c.Raw("message"))
            {
                case "char_lookup":
                    return CasCodec.BuildCharLookup(c.Str("name"));
                case "char_lookup_flagged":
                    return CasCodec.BuildCharLookupFlagged((byte)c.Num("flag_u8"), c.Str("name"));
                case "chat_session":
                    return CasCodec.BuildChatSessionOp(new ChatSessionOp
                    {
                        Op = (byte)c.Num("op_u8"),
                        Arg = c.Num("arg_u32"),
                        Text = Text(c, "text")
                    });
                case "chat_log":
                    return CasCodec.BuildChatLogRequest(c.Num("key_u32"), (ushort)c.Num("field_u16"), c.Str("account"), c.Str("char"));
                case "search":
                    return CasCodec.BuildSearch(new SearchRequest
                    {
                        Text1 = Text(c, "text1"),
                        Text2 = Text(c, "text2"),
                        Flag1 = (byte)c.Num("flag1_u8"),
                        Flag2 = (byte)c.Num("flag2_u8"),
                        Value1 = c.Num("value1_u32"),
                        Value2 = c.Num("value2_u32"),
                        Text3 = Text(c, "text3"),
                        Text4 = Text(c, "text4"),
                        Text5 = Text(c, "text5")
                    });
                case "search_query":
                    return CasCodec.BuildSearchQuery((ushort)c.Num("category_u16"), (byte)c.Num("flag_u8"), c.Str("str1"), c.Str("str2"), c.Str("query"));
                case "item_action":
                    return CasCodec.BuildItemAction(new ItemAction
                    {
                        Action = (byte)c.Num("action_u8"),
                        CasIndex = c.Num("cas_index_u32"),
                        HasFlag = c.Flag("has_flag"),
                        Flag = (byte)c.Num("flag_u8"),
                        Strings = TextList(c, "strings")
                    });
                case "statistics":
                    return CasCodec.BuildStatistics((byte)c.Num("category_u8"), c.Str("begin"), c.Str("end"));
                case "list_request":
                    return CasCodec.BuildListRequest();
                default:
                    throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
            }
        }

        private static byte[] Text(VectorCase c, string key) => Encoding.ASCII.GetBytes(c.Str(key));

        private static byte[][] TextList(VectorCase c, string key)
        {
            string raw = c.Raw(key);
            if (raw == "-")
            {
                return Array.Empty<byte[]>();
            }
            string[] parts = raw.Split(',');
            byte[][] values = new byte[parts.Length][];
            for (int i = 0; i < parts.Length; i++)
            {
                string item = parts[i];
                if (item.StartsWith("repeat:", StringComparison.Ordinal) && item.Length >= 10 && item[8] == ':')
                {
                    item = new string(item[7], int.Parse(item.Substring(9), System.Globalization.CultureInfo.InvariantCulture));
                }
                values[i] = Encoding.ASCII.GetBytes(item);
            }
            return values;
        }
    }
}

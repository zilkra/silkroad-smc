using System;
using System.Collections.Generic;
using System.Globalization;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrUserData;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/sr_user_data.txt.</summary>
    public class SrUserDataVectorTests
    {
        private const string File = "sr_user_data.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 476);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "history":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildHistoryBySerial(c.Str("serial")));
                    break;

                case "detail":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildCharDetail(
                        (byte)c.Num("page_u8"), c.Str("char_name"), c.Num("extra_u32")));
                    break;

                case "nick":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildNickSearch(
                        (byte)c.Num("mode_u8"), c.Str("nickname")));
                    break;

                case "name_search":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildNameSearch(
                        (ushort)c.Num("inner_opcode_u16"), (byte)c.Num("selector_u8"), c.Str("name")));
                    break;

                case "item_search":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildItemSearch(
                        (ushort)c.Num("inner_opcode_u16"), (byte)c.Num("selector_u8"), c.Str("key")));
                    break;

                case "char_item":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildCharItemSearch(
                        (ushort)c.Num("inner_opcode_u16"), (byte)c.Num("selector_u8"), c.Str("char_name"),
                        c.Flag("page7")));
                    break;

                case "siege_search":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildSiegeSearch(
                        (ushort)c.Num("inner_opcode_u16"), (byte)c.Num("selector_u8"), U64(c, "value")));
                    break;

                case "refresh":
                    VectorChecks.AssertBuilt(c, SrUserDataCodec.BuildTwoKeyRefresh(
                        (ushort)c.Num("inner_opcode_u16"), (byte)c.Num("first_u8"), (byte)c.Num("second_u8")));
                    break;

                case "page_data":
                    bool pageOk = SrUserDataCodec.TryParsePageData(VectorChecks.PacketOf(c), out PageDataResult? page, out string? pageError);
                    if (VectorChecks.AssertDecoded(c, pageOk))
                    {
                        Assert.Null(pageError);
                        Assert.Equal(c.Num("result_u8"), (uint)page!.Result);
                        Assert.Equal(c.Flag("failed"), page.Failed);
                        Assert.Equal(c.Num("error_u8"), (uint)page.ErrorCode);
                        Assert.Equal(c.Num("page_u8"), (uint)page.Page);
                        Assert.Equal(c.Flag("has_user_page"), page.HasUserPage);
                        if (page.HasUserPage)
                        {
                            UserPage user = page.User;
                            Assert.Equal(c.Num("a_u8"), (uint)user.A);
                            Assert.Equal(c.Bytes("ref_code"), user.RefCode);
                            Assert.Equal(c.Bytes("b"), user.B);
                            Assert.Equal(c.Num("level_u8"), (uint)user.Level);
                            Assert.Equal(c.Num("max_level_u8"), (uint)user.MaxLevel);
                            Assert.Equal(U64(c, "exp"), user.Exp);
                            Assert.Equal(c.Num("skill_exp_u32"), user.SkillExp);
                            Assert.Equal(c.Num("strength_u16"), (uint)user.Strength);
                            Assert.Equal(c.Num("intellect_u16"), (uint)user.Intellect);
                            Assert.Equal(U64(c, "gold"), user.Gold);
                            Assert.Equal(c.Num("skill_points_u32"), user.SkillPoints);
                            Assert.Equal(c.Num("j_u16"), (uint)user.J);
                            Assert.Equal(c.Num("hwan_count_u8"), (uint)user.HwanCount);
                            Assert.Equal(c.Num("hp_u32"), user.Hp);
                            Assert.Equal(c.Num("mp_u32"), user.Mp);
                            Assert.Equal(c.Bytes("region_name"), user.RegionName);
                            Assert.Equal(c.Num("region_u16"), (uint)user.Region);
                            Assert.Equal(c.Num("pos_x_bits_u32"), unchecked((uint)BitConverter.SingleToInt32Bits(user.PosX)));
                            Assert.Equal(c.Num("pos_y_bits_u32"), unchecked((uint)BitConverter.SingleToInt32Bits(user.PosY)));
                            Assert.Equal(c.Num("pos_z_bits_u32"), unchecked((uint)BitConverter.SingleToInt32Bits(user.PosZ)));
                            Assert.Equal(c.Num("s_u8"), (uint)user.S);
                            Assert.Equal(c.Num("t_u16"), (uint)user.T);
                            Assert.Equal(c.Num("u_u32"), user.U);
                            Assert.Equal(c.Bytes("last_logout"), user.LastLogout);
                            Assert.Equal(c.Bytes("w"), user.W);
                            Assert.Equal(c.Bytes("x"), user.X);
                            Assert.Equal(c.Num("y_u8"), (uint)user.Y);
                            Assert.Equal(c.Num("z_u8"), (uint)user.Z);
                            Assert.Equal(c.Num("aa_u32"), user.Aa);
                            Assert.Equal(c.Num("ab_u32"), user.Ab);
                            Assert.Equal(c.Num("ac_u32"), user.Ac);
                        }
                        Assert.Equal(c.Bytes("payload"), page.Payload);
                    }
                    else
                    {
                        Assert.NotNull(pageError);
                    }
                    break;

                case "nick_page":
                    bool nickOk = SrUserDataCodec.TryParseNickPage(VectorChecks.PacketOf(c), out NickPageResult? nick, out string? nickError);
                    if (VectorChecks.AssertDecoded(c, nickOk))
                    {
                        Assert.Null(nickError);
                        Assert.Equal(c.Num("result_u8"), (uint)nick!.Result);
                        Assert.Equal(c.Flag("failed"), nick.Failed);
                        Assert.Equal(c.Num("error_u8"), (uint)nick.ErrorCode);
                        Assert.Equal(c.Num("flag_u8"), (uint)nick.Flag);
                        Assert.Equal(c.Num("shard_u16"), (uint)nick.Shard);
                        Assert.Equal(c.Dec("entries"), nick.Entries.Count);
                        for (int i = 0; i < nick.Entries.Count; i++)
                        {
                            string p = "r" + i + "_";
                            Assert.Equal(c.Bytes(p + "name"), nick.Entries[i].Name);
                            Assert.Equal(c.Bytes(p + "nick"), nick.Entries[i].Nick);
                        }
                    }
                    else
                    {
                        Assert.NotNull(nickError);
                    }
                    break;

                case "item_page":
                    bool itemOk = SrUserDataCodec.TryParseItemPage(VectorChecks.PacketOf(c), out ItemPageResult? item, out string? itemError);
                    if (VectorChecks.AssertDecoded(c, itemOk))
                    {
                        Assert.Null(itemError);
                        Assert.Equal(c.Num("result_u8"), (uint)item!.Result);
                        Assert.Equal(c.Flag("failed"), item.Failed);
                        Assert.Equal(c.Num("error_u8"), (uint)item.ErrorCode);
                        Assert.Equal(c.Num("first_u8"), (uint)item.First);
                        Assert.Equal(c.Num("second_u8"), (uint)item.Second);
                        Assert.Equal(c.Dec("records"), item.Records.Count);
                        for (int i = 0; i < item.Records.Count; i++)
                        {
                            Assert.Equal(c.Bytes("r" + i + "_raw"), item.Records[i]);
                        }
                    }
                    else
                    {
                        Assert.NotNull(itemError);
                    }
                    break;

                case "union_page":
                    bool unionOk = SrUserDataCodec.TryParseUnionPage(VectorChecks.PacketOf(c), out UnionPageResult? union, out string? unionError);
                    if (VectorChecks.AssertDecoded(c, unionOk))
                    {
                        Assert.Null(unionError);
                        Assert.Equal(c.Num("result_u8"), (uint)union!.Result);
                        Assert.Equal(c.Flag("failed"), union.Failed);
                        Assert.Equal(c.Num("error_u8"), (uint)union.ErrorCode);
                        Assert.Equal(c.Num("flag_u8"), (uint)union.Flag);
                        Assert.Equal(c.Flag("has_union"), union.HasUnion);
                        if (union.HasUnion)
                        {
                            Assert.Equal(c.Bytes("union_name"), union.UnionName);
                            Assert.Equal(c.Num("field_u16"), (uint)union.Field);
                            Assert.Equal(U64(c, "value"), union.Value);
                            Assert.Equal(c.Num("member_count_u32"), union.MemberCount);
                            Assert.Equal(c.Dec("members"), union.Members.Count);
                            for (int i = 0; i < union.Members.Count; i++)
                            {
                                string p = "r" + i + "_";
                                Assert.Equal(c.Bytes(p + "name"), union.Members[i].Name);
                                Assert.Equal(c.Num(p + "rank_u8"), (uint)union.Members[i].Rank);
                            }
                            Assert.Equal(c.Num("records_u32"), (uint)union.Records.Count);
                            for (int i = 0; i < union.Records.Count; i++)
                            {
                                Assert.Equal(c.Num("r" + i + "_value_u32"), union.Records[i]);
                            }
                            Assert.Equal(c.Num("siege_flags_u8"), (uint)union.SiegeFlags);
                            Assert.Equal(c.Num("siege_entries_u32"), (uint)union.SiegeEntries.Count);
                            for (int i = 0; i < union.SiegeEntries.Count; i++)
                            {
                                string p = "e" + i + "_";
                                Assert.Equal(c.Num(p + "kind_u8"), (uint)union.SiegeEntries[i].Kind);
                                Assert.Equal(c.Bytes(p + "text"), union.SiegeEntries[i].Text);
                            }
                        }
                    }
                    else
                    {
                        Assert.NotNull(unionError);
                    }
                    break;

                case "rank_text":
                    Assert.Equal(c.Str("text"), SrUserDataCodec.UnionRankName((byte)c.Num("rank_u8")));
                    break;

                case "relay_error":
                    bool relayOk = SrUserDataCodec.TryParseRelayError(VectorChecks.PacketOf(c), out RelayError? relay, out string? relayError);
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

        private static ulong U64(VectorCase c, string key) => ulong.Parse(c.Raw(key), CultureInfo.InvariantCulture);

        private static uint Constant(string name)
        {
            switch (name)
            {
                case "inner_history": return SrUserDataCodec.InnerHistory;
                case "inner_detail": return SrUserDataCodec.InnerDetail;
                case "inner_nick": return SrUserDataCodec.InnerNick;
                case "page_data": return SrUserDataCodec.OpPageData;
                case "nick_page": return SrUserDataCodec.OpNickPage;
                case "item_page": return SrUserDataCodec.OpItemPage;
                case "union_page": return SrUserDataCodec.OpUnionPage;
                case "relay_error": return SrUserDataCodec.OpRelayError;
                case "max_name_bytes": return (uint)SrUserDataCodec.MaxNameBytes;
                default: throw new Xunit.Sdk.XunitException("unknown constant " + name);
            }
        }
    }
}

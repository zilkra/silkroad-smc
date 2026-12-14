using System;
using System.Collections.Generic;
using System.Globalization;
using Silkroad.Net;
using Silkroad.Smc.Plugins.SrUserEdit;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>Runs vectors/&lt;game build&gt;/sr_user_edit.txt.</summary>
    public class SrUserEditVectorTests
    {
        private const string File = "sr_user_edit.txt";

        public static IEnumerable<object[]> Cases() => VectorFile.Names(File);

        [Fact]
        public void TheFileHoldsAllItsCases()
        {
            Assert.True(VectorFile.Load(File).Count >= 48);
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Case(string name)
        {
            VectorCase c = VectorFile.Find(File, name);
            switch (c.Raw("kind"))
            {
                case "request":
                    Request(c);
                    break;

                case "edit_result":
                    bool editOk = SrUserEditCodec.TryParseEditResult(VectorChecks.PacketOf(c), out EditResult? edit, out string? editError);
                    if (VectorChecks.AssertDecoded(c, editOk))
                    {
                        Assert.Null(editError);
                        Assert.Equal(c.Bytes("body_hex"), edit!.Body);
                        Assert.Equal(c.Raw("failed") == "1", edit.Failed);
                        if (edit.Failed)
                        {
                            Assert.Equal(c.Num("error_code_u8"), (uint)edit.ErrorCode);
                        }
                        else
                        {
                            Assert.Equal(c.Num("mode_u8"), (uint)edit.Mode);
                            Assert.Equal(c.Num("page_u8"), (uint)edit.Page);
                            Assert.Equal(c.Bytes("payload_hex"), edit.Payload);
                        }
                    }
                    else
                    {
                        Assert.NotNull(editError);
                    }
                    break;

                case "account_result":
                    bool accountOk = SrUserEditCodec.TryParseAccountResult(VectorChecks.PacketOf(c), out AccountResult? account, out string? accountError);
                    if (VectorChecks.AssertDecoded(c, accountOk))
                    {
                        Assert.Null(accountError);
                        Assert.Equal(c.Bytes("body_hex"), account!.Body);
                        Assert.Equal(c.Raw("failed") == "1", account.Failed);
                        if (account.Failed)
                        {
                            Assert.Equal(c.Num("error_code_u8"), (uint)account.ErrorCode);
                        }
                        else
                        {
                            Assert.Equal(c.Num("jid_u32"), account.Jid);
                        }
                    }
                    else
                    {
                        Assert.NotNull(accountError);
                    }
                    break;

                case "relay_error":
                    bool relayOk = SrUserEditCodec.TryParseRelayError(VectorChecks.PacketOf(c), out RelayError? relay, out string? relayError);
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
                    Constant(c);
                    break;

                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Raw("kind"));
            }
        }

        private static void Request(VectorCase c)
        {
            switch (c.Raw("message"))
            {
                case "edit":
                    ushort inner = c.Has("inner_opcode_u16") ? (ushort)c.Num("inner_opcode_u16") : SrUserEditCodec.OpInnerEdit;
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildEdit(inner, Parts(c, "parts")));
                    break;
                case "account_lookup":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildAccountLookup(c.Str("text")));
                    break;
                case "char_lookup":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildCharLookup((byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), c.Str("char_name")));
                    break;
                case "char_delete":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildCharDelete((byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), c.Str("char_name")));
                    break;
                case "char_stat_edit":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildCharStatEdit(
                        c.Str("name"), (byte)c.Num("byte_a_u8"), (byte)c.Num("byte_b_u8"), (ushort)c.Num("word_a_u16"),
                        (ushort)c.Num("word_b_u16"), (ushort)c.Num("word_c_u16"), c.Num("dword_u32"),
                        ulong.Parse(c.Raw("qword_a_u64"), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture),
                        ulong.Parse(c.Raw("qword_b_u64"), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture)));
                    break;
                case "char_edit":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildCharEdit(
                        (byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), c.Str("name"), Parts(c, "tail")));
                    break;
                case "record_edit":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildRecordEdit(c.Str("text"), (ushort)c.Num("f0_u16"), c.Num("f1_u32"),
                        c.Num("f2_u32"), c.Num("f3_u32"), (ushort)c.Num("f4_u16")));
                    break;
                case "item_search":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildItemSearch((byte)c.Num("page_u8"), c.Str("owner_name")));
                    break;
                case "item_search_serial":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildItemSearchBySerial(
                        (byte)c.Num("page_u8"), ulong.Parse(c.Raw("serial_u64"), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture)));
                    break;
                case "item_delete":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildItemDelete(
                        (byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), (byte)c.Num("sel3_u8"), c.Str("owner"), Parts(c, "tail")));
                    break;
                case "add_item":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildAddItem(
                        (byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), (byte)c.Num("sel3_u8"), c.Str("owner"), Parts(c, "tail")));
                    break;
                case "rename":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildRenameChar(
                        (byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), Parts(c, "before"), c.Str("new_name")));
                    break;
                case "guild":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildGuildLookup(
                        (byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), c.Str("guild_name")));
                    break;
                case "account_characters":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildAccountCharacters(c.Num("jid_u32")));
                    break;
                case "guild_data":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildGuildData((GuildKey)c.Num("key_u8"), c.Str("name")));
                    break;
                case "member_nick":
                    List<string> nicks = new List<string>();
                    string raw = c.Raw("nicks");
                    if (raw != "-")
                    {
                        foreach (string item in raw.Split(','))
                        {
                            nicks.Add(PartText(item));
                        }
                    }
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildMemberNick(
                        (byte)c.Num("sel1_u8"), (byte)c.Num("sel2_u8"), nicks));
                    break;
                case "numeric":
                    VectorChecks.AssertBuilt(c, SrUserEditCodec.BuildNumericEdit(
                        c.Str("text1"), c.Str("text2"), (byte)c.Num("flag_u8"), c.Num("value_a_u32"), c.Num("value_b_u32"),
                        c.Num("value_c_u32")));
                    break;
                default:
                    throw new Xunit.Sdk.XunitException("unknown message " + c.Raw("message"));
            }
        }

        private static void Constant(VectorCase c)
        {
            uint value;
            switch (c.Raw("name"))
            {
                case "inner_edit":
                    value = SrUserEditCodec.OpInnerEdit;
                    break;
                case "account_lookup":
                    value = SrUserEditCodec.OpAccountLookup;
                    break;
                case "edit_result":
                    value = SrUserEditCodec.OpEditResult;
                    break;
                case "account_result":
                    value = SrUserEditCodec.OpAccountResult;
                    break;
                case "relay_error":
                    value = SrUserEditCodec.OpRelayError;
                    break;
                case "max_char_name_bytes":
                    value = (uint)SrUserEditCodec.MaxCharNameBytes;
                    break;
                case "max_user_name_bytes":
                    value = (uint)SrUserEditCodec.MaxUserNameBytes;
                    break;
                default:
                    throw new Xunit.Sdk.XunitException("unknown constant " + c.Raw("name"));
            }
            Assert.Equal(c.Num("value_u32"), value);
        }

        /// <summary>The parts field: comma separated b:HH, t:TEXT and n:W:HEX; '-' is none.</summary>
        private static List<EditPart> Parts(VectorCase c, string key)
        {
            List<EditPart> parts = new List<EditPart>();
            string raw = c.Raw(key);
            if (raw == "-")
            {
                return parts;
            }
            foreach (string item in raw.Split(','))
            {
                if (item.StartsWith("b:", StringComparison.Ordinal))
                {
                    parts.Add(SrUserEditCodec.BytePart(byte.Parse(item.Substring(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture)));
                }
                else if (item.StartsWith("t:", StringComparison.Ordinal))
                {
                    parts.Add(SrUserEditCodec.TextPart(PartText(item.Substring(2))));
                }
                else if (item.StartsWith("n:", StringComparison.Ordinal))
                {
                    int colon = item.IndexOf(':', 2);
                    if (colon < 0)
                    {
                        throw new InvalidOperationException(c.Name + ": part '" + item + "' has no value");
                    }
                    byte width = byte.Parse(item.Substring(2, colon - 2), NumberStyles.None, CultureInfo.InvariantCulture);
                    ulong number = ulong.Parse(item.Substring(colon + 1), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
                    parts.Add(SrUserEditCodec.NumberPart(width, number));
                }
                else
                {
                    throw new InvalidOperationException(c.Name + ": unknown part '" + item + "'");
                }
            }
            return parts;
        }

        private static string PartText(string value)
        {
            if (value == "-")
            {
                return "";
            }
            if (value.StartsWith("repeat:", StringComparison.Ordinal) && value.Length >= 10 && value[8] == ':')
            {
                return new string(value[7], int.Parse(value.Substring(9), CultureInfo.InvariantCulture));
            }
            return value;
        }
    }
}

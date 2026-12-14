using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrUserEdit
{
    /// <summary>
    /// The SR_UserEdit plugin of the console (the character editor / repair tool), as a pure codec: relayed
    /// 0x4007 edits, one direct 0x7411 account lookup, and their answers (0x8007, 0xB411) plus the GlobalManager's
    /// 0xB203 relay failure. The shared vectors in <c>vectors/&lt;game build&gt;/sr_user_edit.txt</c> pin every
    /// message. A builder that refuses its input returns an empty packet (opcode 0, nothing to send).
    /// <para>
    /// Every 0x4007 message is the inner body of a relayed message:
    /// <c>[u16 target body][u16 0x4007][mode u8][page u8][optional sub u8][payload]</c>. Mode 0 is a read (the shard's
    /// CCharDataSelector), mode 1 a write (CCharDataEditor); the shard refuses any other mode (SR_ShardManager.exe
    /// FUN_00466630). The page picks the table: 0 position, 1 rename, 2 delete, 3 character stats, 4 guild stats, 6 PK,
    /// 7 trijob, 9, 0x13 and 0xa items, 0xb guild storage, 0xc timed job, 0xd guild member and so on. The target body id is
    /// written by the relay, so the builders produce the inner packet and the caller sends it to a shard. The generic
    /// builders take the selector bytes as arguments, so a caller can build a write with them; the console does not.
    /// </para>
    /// </summary>
    public static class SrUserEditCodec
    {
        /// <summary>The inner opcode of the relayed edit messages: 0x4007.</summary>
        public const ushort OpInnerEdit = 0x4007;

        /// <summary>The direct account lookup request: 0x7411.</summary>
        public const ushort OpAccountLookup = 0x7411;

        /// <summary>The answer to a relayed edit: 0x8007.</summary>
        public const ushort OpEditResult = 0x8007;

        /// <summary>The answer to the account lookup: 0xB411.</summary>
        public const ushort OpAccountResult = 0xB411;

        /// <summary>The GlobalManager's relay failure: 0xB203.</summary>
        public const ushort OpRelayError = 0xB203;

        /// <summary>Selector mode of a read (the shard's CCharDataSelector).</summary>
        public const byte ModeRead = 0;

        /// <summary>Selector mode of a write (the shard's CCharDataEditor).</summary>
        public const byte ModeWrite = 1;

        /// <summary>The character name limit of the console's editor ("under 32 bytes"); the codec does not enforce it.</summary>
        public const int MaxCharNameBytes = 0x20;

        /// <summary>The user name limit of the console's lookup ("under 128 bytes"); the codec does not enforce it.</summary>
        public const int MaxUserNameBytes = 0x80;

        /// <summary>The u16 text length prefix cannot hold more than this many bytes.</summary>
        private const int MaxWireTextBytes = 0xffff;

        /// <summary>A part that is one raw byte.</summary>
        public static EditPart BytePart(byte value) => new EditPart(EditPartKind.Byte, value, new byte[0], 0, 0);

        /// <summary>
        /// A part that is a string, written as <c>[u16 len]bytes</c>. Text outside ASCII needs
        /// <paramref name="encoding"/>; a character the encoding does not have is an error.
        /// </summary>
        public static EditPart TextPart(string text, Encoding? encoding = null)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            return TextPart(WireText.Encode(text, encoding, nameof(text)));
        }

        /// <summary>A part that is a string already in its wire bytes.</summary>
        public static EditPart TextPart(ReadOnlySpan<byte> text) => new EditPart(EditPartKind.Text, 0, text.ToArray(), 0, 0);

        /// <summary>A part that is a number of <paramref name="width"/> bytes (1, 2, 4 or 8), written little-endian.</summary>
        public static EditPart NumberPart(byte width, ulong value) => new EditPart(EditPartKind.Number, 0, new byte[0], width, value);

        /// <summary>The generic 0x4007 builder: opcode 0x4007, then <paramref name="parts"/> verbatim.</summary>
        public static Packet BuildEdit(IEnumerable<EditPart> parts) => BuildEdit(OpInnerEdit, parts);

        /// <summary>
        /// The generic 0x4007 builder with an explicit inner opcode, for a site whose opcode is not confirmed
        /// against a server. A text over 65535 bytes or a part width other than 1, 2, 4 or 8 gives an empty packet.
        /// </summary>
        public static Packet BuildEdit(ushort innerOpcode, IEnumerable<EditPart> parts)
        {
            if (parts == null)
            {
                throw new ArgumentNullException(nameof(parts));
            }
            BodyWriter writer = new BodyWriter();
            foreach (EditPart part in parts)
            {
                if (part == null)
                {
                    throw new ArgumentException("A part is null.", nameof(parts));
                }
                switch (part.Kind)
                {
                    case EditPartKind.Byte:
                        writer.U8(part.Byte);
                        break;
                    case EditPartKind.Text:
                        if (part.Text.Length > MaxWireTextBytes)
                        {
                            return new Packet();
                        }
                        writer.String(part.Text);
                        break;
                    case EditPartKind.Number:
                        if (!TryNumber(writer, part.Width, part.Number))
                        {
                            return new Packet();
                        }
                        break;
                    default:
                        return new Packet();
                }
            }
            return new Packet { Opcode = innerOpcode, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7411 account lookup: <c>[u16 len]user name</c>, no body id and no inner opcode. A name over
        /// 65535 bytes gives an empty packet. Text outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildAccountLookup(string userName, Encoding? encoding = null)
        {
            if (userName == null)
            {
                throw new ArgumentNullException(nameof(userName));
            }
            return BuildAccountLookup(WireText.Encode(userName, encoding, nameof(userName)));
        }

        /// <summary>The account lookup with the user name already in its wire bytes.</summary>
        public static Packet BuildAccountLookup(ReadOnlySpan<byte> userName)
        {
            if (userName.Length > MaxWireTextBytes)
            {
                return new Packet();
            }
            return new Packet { Opcode = OpAccountLookup, Body = new BodyWriter().String(userName).ToArray() };
        }

        /// <summary>
        /// A read with a character name: 0x4007, <paramref name="mode"/>, <paramref name="page"/>, the name. The
        /// character lookup is mode 0, page 3 (SR_UserEdit.dll FUN_1000edd0); the position (0), PK (6), trijob (7),
        /// timed-job (0xc) and trijob nickname (0xe) lookups have the same shape. A lookup is a read: a mode other
        /// than 0 gives an empty packet, so this function cannot build a delete or an edit.
        /// </summary>
        public static Packet BuildCharLookup(byte mode, byte page, string charName, Encoding? encoding = null)
        {
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            if (mode != ModeRead)
            {
                return new Packet();
            }
            return BuildSelectorText(mode, page, WireText.Encode(charName, encoding, nameof(charName)));
        }

        /// <summary>
        /// The character delete (SR_UserEdit.dll FUN_1000f7c0, after its "delete this character permanantly" question):
        /// 0x4007, mode 1, page 2, the name; the shard runs _ForceDeleteCharacter. Any other mode or page gives an
        /// empty packet.
        /// </summary>
        public static Packet BuildCharDelete(byte mode, byte page, string charName, Encoding? encoding = null)
        {
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            if (mode != ModeWrite || page != 2)
            {
                return new Packet();
            }
            return BuildSelectorText(mode, page, WireText.Encode(charName, encoding, nameof(charName)));
        }

        /// <summary>
        /// The character stat update (SR_UserEdit.dll FUN_1000f8b0, the editor's "Update" button): 0x4007, mode 1, page 3,
        /// the name, then u8, u8, u16, u16, u16, u32, u64, u64. The shard runs
        /// <c>_EditCharStat 'name', %d x6, %I64d x2</c>, so the widths and the order are settled. By the order of the
        /// dialog checks the two bytes are the current and the maximum level and the two u64 are RemainGold and ExpOffset;
        /// which of the three u16 and the u32 is which stat is not settled, so the parameters are named by position. The
        /// console has no verb for this message.
        /// </summary>
        public static Packet BuildCharStatEdit(string name, byte byteA, byte byteB, ushort wordA, ushort wordB, ushort wordC, uint dword,
            ulong qwordA, ulong qwordB, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildEdit(OpInnerEdit, new[]
            {
                BytePart(ModeWrite), BytePart(3), TextPart(WireText.Encode(name, encoding, nameof(name))), BytePart(byteA),
                BytePart(byteB), NumberPart(2, wordA), NumberPart(2, wordB), NumberPart(2, wordC), NumberPart(4, dword),
                NumberPart(8, qwordA), NumberPart(8, qwordB)
            });
        }

        /// <summary>
        /// A write that is mode, page, name, then fixed fields: 0x4007, the two selectors, the name, then
        /// <paramref name="tail"/>. The PK edit (SR_UserEdit.dll FUN_10016c10) is mode 1, page 6 with a u8, a u16 and a u32
        /// (the shard runs <c>_EditCharPK 'name', %d, %d, %d</c>). The dialog labels read Daily PK, PK Penalty Level and
        /// PK Penalty Point, but the machine code does not tie a label to a field, so the console has no verb for it.
        /// </summary>
        public static Packet BuildCharEdit(byte mode, byte page, string name, IEnumerable<EditPart> tail, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildWithTail(mode, page, name, tail, encoding, nameof(name));
        }

        /// <summary>
        /// The position change (SR_UserEdit.dll FUN_100178f0): 0x4007, 1, 0, the name, u16 region, three 4-byte values and
        /// a last u16. The three 4-byte values are IEEE floats (X, Y, Z; the plugin loads them with fld) and are passed as
        /// raw bits. The shard runs <c>_ModifyCharPos 'name', %d, %f, %f, %f, %d</c>. No console verb.
        /// </summary>
        public static Packet BuildRecordEdit(string name, ushort region, uint xBits, uint yBits, uint zBits, ushort last, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            byte[] encoded = WireText.Encode(name, encoding, nameof(name));
            return BuildEdit(OpInnerEdit, new[]
            {
                BytePart(0x01), BytePart(0x00), TextPart(encoded), NumberPart(2, region), NumberPart(4, xBits), NumberPart(4, yBits),
                NumberPart(4, zBits), NumberPart(2, last)
            });
        }

        /// <summary>
        /// Item search by owner name: 0x4007, 0, <paramref name="page"/>, 1, the name. The page is 9 (character
        /// inventory), 0x13 (avatar inventory), 0xa (character storage) or 0xb (guild storage, the name is then the guild
        /// name), as SR_UserEdit.dll FUN_10012850 and FUN_1001da30 map the view. Any other page gives an empty packet.
        /// </summary>
        public static Packet BuildItemSearch(byte page, string ownerName, Encoding? encoding = null)
        {
            if (ownerName == null)
            {
                throw new ArgumentNullException(nameof(ownerName));
            }
            if (!IsItemPage(page))
            {
                return new Packet();
            }
            return BuildEdit(OpInnerEdit, new[]
            {
                BytePart(ModeRead), BytePart(page), BytePart(1), TextPart(WireText.Encode(ownerName, encoding, nameof(ownerName)))
            });
        }

        /// <summary>
        /// Item search by serial: 0x4007, 0, <paramref name="page"/>, 3, then the serial as an 8-byte number, not as text
        /// (SR_UserEdit.dll FUN_10012850 parses the dialog text with FUN_1000ff40 first). Any page that is not an item page
        /// gives an empty packet.
        /// </summary>
        public static Packet BuildItemSearchBySerial(byte page, ulong serial)
        {
            if (!IsItemPage(page))
            {
                return new Packet();
            }
            return BuildEdit(OpInnerEdit, new[] { BytePart(ModeRead), BytePart(page), BytePart(3), NumberPart(8, serial) });
        }

        /// <summary>
        /// Item delete: 0x4007, mode, page, sub, the OWNER NAME (not a serial), then <paramref name="tail"/>. Retail sends,
        /// for a character item (pages 9, 0x13, 0xa; SR_UserEdit.dll FUN_10012ed0), u8 slot, u32, u64 taken from the
        /// selected list row, and for guild storage (page 0xb; FUN_1001e090) only the u8 slot. The shard runs
        /// <c>_SMC_DEL_ITEM kind, 'owner', slot</c> and uses the slot only. What the u32 and the u64 hold is not settled,
        /// so the console has no verb for this message.
        /// </summary>
        public static Packet BuildItemDelete(byte mode, byte page, byte sub, string ownerName, IEnumerable<EditPart> tail, Encoding? encoding = null)
        {
            if (ownerName == null)
            {
                throw new ArgumentNullException(nameof(ownerName));
            }
            return BuildThreeSelectorTail(mode, page, sub, ownerName, tail, encoding, nameof(ownerName));
        }

        /// <summary>
        /// Add item (sub 2; SR_UserEdit.dll FUN_10013490 and FUN_1001e610): 0x4007, mode, page, sub, the OWNER NAME, then a
        /// 0x143-byte item record that is not decoded here. No console verb.
        /// </summary>
        public static Packet BuildAddItem(byte mode, byte page, byte sub, string ownerName, IEnumerable<EditPart> tail, Encoding? encoding = null)
        {
            if (ownerName == null)
            {
                throw new ArgumentNullException(nameof(ownerName));
            }
            return BuildThreeSelectorTail(mode, page, sub, ownerName, tail, encoding, nameof(ownerName));
        }

        /// <summary>
        /// Rename (mode 1, page 1; SR_UserEdit.dll FUN_10015d60): 0x4007, the two selectors, <paramref name="before"/>, then
        /// the new name. Retail's <paramref name="before"/> is u32 user JID, u32 0, u32 character id and the old name as a
        /// text part. The shard runs <c>_RenameCharNameByID charid, 'new name'</c>.
        /// </summary>
        public static Packet BuildRenameChar(byte mode, byte page, IEnumerable<EditPart> before, string newName, Encoding? encoding = null)
        {
            if (before == null)
            {
                throw new ArgumentNullException(nameof(before));
            }
            if (newName == null)
            {
                throw new ArgumentNullException(nameof(newName));
            }
            List<EditPart> parts = new List<EditPart> { BytePart(mode), BytePart(page) };
            parts.AddRange(before);
            parts.Add(TextPart(WireText.Encode(newName, encoding, nameof(newName))));
            return BuildEdit(OpInnerEdit, parts);
        }

        /// <summary>
        /// A guild read with a name: 0x4007, mode, page, the name. The guild lookup is mode 0, page 0xd (SR_UserEdit.dll
        /// FUN_1001f5e0). A mode other than 0 gives an empty packet. The page 4
        /// lookups carry a third selector byte: see <see cref="BuildGuildData"/>.
        /// </summary>
        public static Packet BuildGuildLookup(byte mode, byte page, string guildName, Encoding? encoding = null)
        {
            if (guildName == null)
            {
                throw new ArgumentNullException(nameof(guildName));
            }
            if (mode != ModeRead)
            {
                return new Packet();
            }
            return BuildSelectorText(mode, page, WireText.Encode(guildName, encoding, nameof(guildName)));
        }

        /// <summary>
        /// The characters of an account (the Char Name tab; SR_UserEdit.dll FUN_10015ab0): 0x4007, mode 0, page 1, the user
        /// JID. The shard runs _QueryCharName.
        /// </summary>
        public static Packet BuildAccountCharacters(uint userJid) =>
            BuildEdit(OpInnerEdit, new[] { BytePart(ModeRead), BytePart(1), NumberPart(4, userJid) });

        /// <summary>
        /// The guild data (the Guild tab): 0x4007, mode 0, page 4, the key, the name. The key says what the name is; any
        /// other key gives an empty packet.
        /// </summary>
        public static Packet BuildGuildData(GuildKey key, string name, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            if (key != GuildKey.CharacterName && key != GuildKey.GuildName)
            {
                return new Packet();
            }
            return BuildEdit(OpInnerEdit, new[]
            {
                BytePart(ModeRead), BytePart(4), BytePart((byte)key), TextPart(WireText.Encode(name, encoding, nameof(name))),
            });
        }

        /// <summary>
        /// "Modify selected member nick" (mode 1, page 0xd; SR_UserEdit.dll FUN_1001fb80): 0x4007, the two selectors, then one
        /// string per entry. Retail sends three, in this order: guild name, character name, new nickname (the shard logs
        /// "Update GuildMember Nickname(guild: %s, char: %s, nick: %s)").
        /// </summary>
        public static Packet BuildMemberNick(byte mode, byte page, IEnumerable<string> nicks, Encoding? encoding = null)
        {
            if (nicks == null)
            {
                throw new ArgumentNullException(nameof(nicks));
            }
            List<EditPart> parts = new List<EditPart> { BytePart(mode), BytePart(page) };
            foreach (string nick in nicks)
            {
                if (nick == null)
                {
                    throw new ArgumentException("A nick is null.", nameof(nicks));
                }
                parts.Add(TextPart(WireText.Encode(nick, encoding, nameof(nicks))));
            }
            return BuildEdit(OpInnerEdit, parts);
        }

        /// <summary>
        /// The guild edit (SR_UserEdit.dll FUN_10022120): 0x4007, 1, 4, two strings, then u8, u32, u32, u32 (13 tail bytes;
        /// the last two numbers were 2 and 4 bytes before). The shard runs <c>_EditGuildStat 'name', %d x4</c> and
        /// <c>_RenameGuildName 'old', 'new'</c>. Which edit box is which number, and which string is the old or the new name,
        /// is not settled, so the parameters are named by position. No console verb.
        /// </summary>
        public static Packet BuildNumericEdit(string text1, string text2, byte flag, uint valueA, uint valueB, uint valueC, Encoding? encoding = null)
        {
            if (text1 == null)
            {
                throw new ArgumentNullException(nameof(text1));
            }
            if (text2 == null)
            {
                throw new ArgumentNullException(nameof(text2));
            }
            return BuildEdit(OpInnerEdit, new[]
            {
                BytePart(ModeWrite), BytePart(4), TextPart(WireText.Encode(text1, encoding, nameof(text1))),
                TextPart(WireText.Encode(text2, encoding, nameof(text2))), BytePart(flag), NumberPart(4, valueA),
                NumberPart(4, valueB), NumberPart(4, valueC)
            });
        }

        /// <summary>
        /// Reads the 0x8007 answer (SR_UserEdit.dll FUN_100018a0): u8 result; 2 is a failure followed by one error code
        /// byte; otherwise u8 mode, u8 page and the page payload, which is kept raw. A body that ends inside the result,
        /// error code, mode or page byte is refused.
        /// </summary>
        public static bool TryParseEditResult(Packet packet, [NotNullWhen(true)] out EditResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpEditResult)
            {
                error = "wrong opcode";
                return false;
            }
            byte[] body = packet.Body;
            if (body.Length < 1)
            {
                error = "truncated result byte";
                return false;
            }
            if (body[0] == 2)
            {
                if (body.Length < 2)
                {
                    error = "truncated error code";
                    return false;
                }
                result = new EditResult(body, body[0], true, body[1], 0, 0, new byte[0]);
                error = null;
                return true;
            }
            if (body.Length < 3)
            {
                error = "truncated mode or page byte";
                return false;
            }
            byte[] payload = new byte[body.Length - 3];
            Array.Copy(body, 3, payload, 0, payload.Length);
            result = new EditResult(body, body[0], false, 0, body[1], body[2], payload);
            error = null;
            return true;
        }

        /// <summary>
        /// The text retail prints for an 0x8007 error code (SR_UserEdit.dll FUN_10001760); "unknown" for the codes it does
        /// not name.
        /// </summary>
        public static string EditErrorText(byte code)
        {
            switch (code)
            {
                case 3: return "invalid operation";
                case 4: return "cannot find target";
                case 5: return "invalid request message";
                case 6: return "cannot find character";
                case 7: return "database query failed";
                case 8: return "invalid session id";
                case 9: return "invalid overlap id";
                case 12: return "invalid storage type";
                case 14: return "user in game";
                case 15: return "servers are in standby state";
                default: return "unknown";
            }
        }

        /// <summary>
        /// Reads the 0xB411 answer (SR_UserEdit.dll FUN_10015460): u8 result; 2 is a failure followed by one code byte
        /// (1 "cannot find user", any other "internal error"); otherwise the user JID and a character list follow and the
        /// body is kept raw.
        /// </summary>
        public static bool TryParseAccountResult(Packet packet, [NotNullWhen(true)] out AccountResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpAccountResult)
            {
                error = "wrong opcode";
                return false;
            }
            byte[] body = packet.Body;
            if (body.Length < 1)
            {
                error = "truncated result byte";
                return false;
            }
            if (body[0] == 2)
            {
                if (body.Length < 2)
                {
                    error = "truncated error code";
                    return false;
                }
                result = new AccountResult(body, body[0], true, body[1], 0);
            }
            else
            {
                if (body.Length < 5)
                {
                    error = "truncated user JID";
                    return false;
                }
                result = new AccountResult(body, body[0], false, 0, (uint)(body[1] | (body[2] << 8) | (body[3] << 16) | (body[4] << 24)));
            }
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB203 relay failure: <c>{u8 02, u16 target body, u16 inner opcode}</c>. A body under five
        /// bytes, or one whose first byte is not 2, is refused. Bytes after the fifth are ignored.
        /// </summary>
        public static bool TryParseRelayError(Packet packet, [NotNullWhen(true)] out RelayError? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpRelayError)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (reader.Remaining < 5)
            {
                error = "truncated 0xb203 failure body";
                return false;
            }
            if (!reader.TryU8(out byte first) || first != 0x02)
            {
                error = "0xb203 body is not a relay failure (first byte is not 02)";
                return false;
            }
            reader.TryU16(out ushort bodyId);
            reader.TryU16(out ushort opcode);
            result = new RelayError(bodyId, opcode);
            error = null;
            return true;
        }

        private static bool IsItemPage(byte page) => page == 9 || page == 0x13 || page == 0xa || page == 0xb;

        private static Packet BuildSelectorText(byte sel1, byte sel2, ReadOnlySpan<byte> text)
        {
            return BuildEdit(OpInnerEdit, new[] { BytePart(sel1), BytePart(sel2), TextPart(text) });
        }

        private static Packet BuildWithTail(byte sel1, byte sel2, string name, IEnumerable<EditPart> tail, Encoding? encoding, string parameter)
        {
            if (tail == null)
            {
                throw new ArgumentNullException(nameof(tail));
            }
            List<EditPart> parts = new List<EditPart> { BytePart(sel1), BytePart(sel2), TextPart(WireText.Encode(name, encoding, parameter)) };
            parts.AddRange(tail);
            return BuildEdit(OpInnerEdit, parts);
        }

        private static Packet BuildThreeSelectorTail(byte sel1, byte sel2, byte sel3, string owner, IEnumerable<EditPart> tail, Encoding? encoding, string parameter)
        {
            if (tail == null)
            {
                throw new ArgumentNullException(nameof(tail));
            }
            List<EditPart> parts = new List<EditPart>
            {
                BytePart(sel1), BytePart(sel2), BytePart(sel3), TextPart(WireText.Encode(owner, encoding, parameter))
            };
            parts.AddRange(tail);
            return BuildEdit(OpInnerEdit, parts);
        }

        private static bool TryNumber(BodyWriter writer, byte width, ulong value)
        {
            switch (width)
            {
                case 1:
                    writer.U8((byte)value);
                    return true;
                case 2:
                    writer.U16((ushort)value);
                    return true;
                case 4:
                    writer.U32((uint)value);
                    return true;
                case 8:
                    writer.U32((uint)value);
                    writer.U32((uint)(value >> 32));
                    return true;
                default:
                    return false;
            }
        }
    }
}

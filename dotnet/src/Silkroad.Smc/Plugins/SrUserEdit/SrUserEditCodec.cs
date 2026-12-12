using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrUserEdit
{
    /// <summary>
    /// The SR_UserEdit plugin of the console (the character editor / repair tool), as a pure codec: 36 relayed
    /// 0x4007 edits, one direct 0x7411 account lookup, and their answers (0x8007, 0xB411) plus the GlobalManager's
    /// 0xB203 relay failure. The shared vectors in <c>vectors/&lt;game build&gt;/sr_user_edit.txt</c> pin every
    /// message. A builder that refuses its input returns an empty packet (opcode 0, nothing to send).
    /// <para>
    /// Every 0x4007 message is the inner body of a relayed message:
    /// <c>[u16 target body][u16 0x4007][2 to 4 selectors][optional [u16 len]text][optional fixed fields]</c>.
    /// The target body id is written by the relay, so the builders produce the inner packet and the caller sends it
    /// to a shard. Most selector values and several tail widths are not confirmed against a server, so they are
    /// caller arguments.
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
        /// Character lookup: opcode 0x4007, two selector bytes, then the character name. The selector values are
        /// not confirmed against a server.
        /// </summary>
        public static Packet BuildCharLookup(byte sel1, byte sel2, string charName, Encoding? encoding = null)
        {
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            return BuildSelectorText(sel1, sel2, WireText.Encode(charName, encoding, nameof(charName)));
        }

        /// <summary>
        /// The confirmed character delete, the same shape as the lookup. The selector values are not confirmed
        /// against a server.
        /// </summary>
        public static Packet BuildCharDelete(byte sel1, byte sel2, string charName, Encoding? encoding = null)
        {
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            return BuildSelectorText(sel1, sel2, WireText.Encode(charName, encoding, nameof(charName)));
        }

        /// <summary>
        /// The full-record delete: opcode 0x4007, two selectors, the character name, then the fields read from the
        /// editor object. The widths and meanings of those tail fields are not confirmed against a server, so the
        /// caller supplies them as parts.
        /// </summary>
        public static Packet BuildCharDeleteFull(byte sel1, byte sel2, string charName, IEnumerable<EditPart> tail, Encoding? encoding = null)
        {
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            return BuildWithTail(sel1, sel2, charName, tail, encoding, nameof(charName));
        }

        /// <summary>
        /// The character edit: the inner opcode 0x4007, two selectors, the name, then the object fields. The inner
        /// opcode at that site and the widths of the tail fields are not confirmed against a server.
        /// </summary>
        public static Packet BuildCharEdit(byte sel1, byte sel2, string name, IEnumerable<EditPart> tail, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildWithTail(sel1, sel2, name, tail, encoding, nameof(name));
        }

        /// <summary>
        /// The literal record edit: 0x4007, <c>01 00</c>, a text, then u16, u32, u32, u32 and u16. The meaning of
        /// the fields and the text is not confirmed against a server.
        /// </summary>
        public static Packet BuildRecordEdit(string text, ushort f0, uint f1, uint f2, uint f3, ushort f4, Encoding? encoding = null)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            byte[] encoded = WireText.Encode(text, encoding, nameof(text));
            return BuildEdit(OpInnerEdit, new[]
            {
                BytePart(0x01), BytePart(0x00), TextPart(encoded), NumberPart(2, f0), NumberPart(4, f1), NumberPart(4, f2),
                NumberPart(4, f3), NumberPart(2, f4)
            });
        }

        /// <summary>
        /// Item edit by serial: 0x4007, three selectors and the serial text. The console requires the serial to be
        /// numeric and sends it as text; the codec does not check it. The selector values are not confirmed against
        /// a server.
        /// </summary>
        public static Packet BuildItemEdit(byte sel1, byte sel2, byte sel3, string serial, Encoding? encoding = null)
        {
            if (serial == null)
            {
                throw new ArgumentNullException(nameof(serial));
            }
            return BuildEdit(OpInnerEdit, new[]
            {
                BytePart(sel1), BytePart(sel2), BytePart(sel3), TextPart(WireText.Encode(serial, encoding, nameof(serial)))
            });
        }

        /// <summary>Item delete: 0x4007, three selectors, the serial text, then the trailing fields.</summary>
        public static Packet BuildItemDelete(byte sel1, byte sel2, byte sel3, string serial, IEnumerable<EditPart> tail, Encoding? encoding = null)
        {
            if (serial == null)
            {
                throw new ArgumentNullException(nameof(serial));
            }
            return BuildThreeSelectorTail(sel1, sel2, sel3, serial, tail, encoding, nameof(serial));
        }

        /// <summary>Add item: the same shape as the item delete.</summary>
        public static Packet BuildAddItem(byte sel1, byte sel2, byte sel3, string serial, IEnumerable<EditPart> tail, Encoding? encoding = null)
        {
            if (serial == null)
            {
                throw new ArgumentNullException(nameof(serial));
            }
            return BuildThreeSelectorTail(sel1, sel2, sel3, serial, tail, encoding, nameof(serial));
        }

        /// <summary>
        /// Rename: 0x4007, two selectors, the fields taken from the editor object (the old name among them, as a
        /// part), then the new name as a second string. The object fields' meaning is not confirmed against a
        /// server.
        /// </summary>
        public static Packet BuildRenameChar(byte sel1, byte sel2, IEnumerable<EditPart> before, string newName, Encoding? encoding = null)
        {
            if (before == null)
            {
                throw new ArgumentNullException(nameof(before));
            }
            if (newName == null)
            {
                throw new ArgumentNullException(nameof(newName));
            }
            List<EditPart> parts = new List<EditPart> { BytePart(sel1), BytePart(sel2) };
            parts.AddRange(before);
            parts.Add(TextPart(WireText.Encode(newName, encoding, nameof(newName))));
            return BuildEdit(OpInnerEdit, parts);
        }

        /// <summary>
        /// Guild lookup: 0x4007, two selectors, then the guild name as one string. The selector values are not
        /// confirmed against a server.
        /// </summary>
        public static Packet BuildGuildLookup(byte sel1, byte sel2, string guildName, Encoding? encoding = null)
        {
            if (guildName == null)
            {
                throw new ArgumentNullException(nameof(guildName));
            }
            return BuildSelectorText(sel1, sel2, WireText.Encode(guildName, encoding, nameof(guildName)));
        }

        /// <summary>
        /// "Modify selected member nick": 0x4007, two selectors, then one string per nick. The selector values are
        /// not confirmed against a server.
        /// </summary>
        public static Packet BuildMemberNick(byte sel1, byte sel2, IEnumerable<string> nicks, Encoding? encoding = null)
        {
            if (nicks == null)
            {
                throw new ArgumentNullException(nameof(nicks));
            }
            List<EditPart> parts = new List<EditPart> { BytePart(sel1), BytePart(sel2) };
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
        /// Numeric edit: 0x4007, two selectors, two strings, then u8, u32, u16 and u32 (11 tail bytes). The widths
        /// follow the declared types and are not confirmed against a server.
        /// </summary>
        public static Packet BuildNumericEdit(byte sel1, byte sel2, string text1, string text2, byte flag, uint value, ushort mid, uint last, Encoding? encoding = null)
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
                BytePart(sel1), BytePart(sel2), TextPart(WireText.Encode(text1, encoding, nameof(text1))),
                TextPart(WireText.Encode(text2, encoding, nameof(text2))), BytePart(flag), NumberPart(4, value),
                NumberPart(2, mid), NumberPart(4, last)
            });
        }

        /// <summary>
        /// Reads the 0x8007 answer. Only the opcode is checked: the retail handler of this answer was never
        /// recovered in a form that shows a field, so the body is kept verbatim and nothing is truncated.
        /// </summary>
        public static bool TryParseEditResult(Packet packet, [NotNullWhen(true)] out EditResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            if (packet.Opcode != OpEditResult)
            {
                result = null;
                error = "wrong opcode";
                return false;
            }
            result = new EditResult(packet.Body);
            error = null;
            return true;
        }

        /// <summary>Reads the 0xB411 answer; only the opcode is checked and the body is kept verbatim.</summary>
        public static bool TryParseAccountResult(Packet packet, [NotNullWhen(true)] out AccountResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            if (packet.Opcode != OpAccountResult)
            {
                result = null;
                error = "wrong opcode";
                return false;
            }
            result = new AccountResult(packet.Body);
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

        private static Packet BuildThreeSelectorTail(byte sel1, byte sel2, byte sel3, string serial, IEnumerable<EditPart> tail, Encoding? encoding, string parameter)
        {
            if (tail == null)
            {
                throw new ArgumentNullException(nameof(tail));
            }
            List<EditPart> parts = new List<EditPart>
            {
                BytePart(sel1), BytePart(sel2), BytePart(sel3), TextPart(WireText.Encode(serial, encoding, parameter))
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

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>
    /// The SR_UserData plugin of the console (the shard user-data browser), as a pure codec: eight relayed
    /// page requests and the five answers, plus the relay failure. The shared vectors in
    /// <c>vectors/&lt;game build&gt;/sr_user_data.txt</c> pin every message.
    /// <para>
    /// Every request is relayed to a shard manager: the builders return the inner message and the caller
    /// sends it to the shard body. Several builders take the inner opcode and selector bytes because the
    /// export does not settle them (CAPTURE_GATED).
    /// </para>
    /// </summary>
    public static class SrUserDataCodec
    {
        /// <summary>The inner opcode of the history-by-serial query.</summary>
        public const ushort InnerHistory = 0x4001;

        /// <summary>The inner opcode of the character-detail query.</summary>
        public const ushort InnerDetail = 0x4002;

        /// <summary>The inner opcode of the nickname search.</summary>
        public const ushort InnerNick = 0x4008;

        /// <summary>The user/character page answer.</summary>
        public const ushort OpPageData = 0x8002;

        /// <summary>The nickname page answer.</summary>
        public const ushort OpNickPage = 0x8008;

        /// <summary>The item page answer.</summary>
        public const ushort OpItemPage = 0x800c;

        /// <summary>The union (alliance) page answer.</summary>
        public const ushort OpUnionPage = 0x8010;

        /// <summary>The relay-failure answer.</summary>
        public const ushort OpRelayError = 0xb203;

        /// <summary>The longest name the export's name guards accept, in bytes; a key longer than this is rejected.</summary>
        public const int MaxNameBytes = 0x20;

        private const int NickRecordBytes = 0xc0;
        private const int NickNameBytes = 0x80;
        private const int NickNickBytes = 0x40;
        private const int ItemRecordBytes = 0x17;

        /// <summary>
        /// The inner 0x4001 history-by-serial query: the bytes 4 and 0, the serial, three strings (empty,
        /// empty and "SMC"), then the u32 0x32. CAPTURE_GATED: the two leading bytes' width is not visible in
        /// the export.
        /// </summary>
        public static Packet BuildHistoryBySerial(string serial, Encoding? encoding = null)
        {
            if (serial == null)
            {
                throw new ArgumentNullException(nameof(serial));
            }
            return BuildHistoryBySerial(WireText.Encode(serial, encoding, nameof(serial)));
        }

        /// <summary>The history-by-serial query with the serial as raw bytes.</summary>
        public static Packet BuildHistoryBySerial(ReadOnlySpan<byte> serial)
        {
            if (serial.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(4).U8(0).String(serial).String(Array.Empty<byte>()).String(Array.Empty<byte>())
                .String(new byte[] { (byte)'S', (byte)'M', (byte)'C' }).U32(0x32);
            return new Packet { Opcode = InnerHistory, Body = writer.ToArray() };
        }

        /// <summary>
        /// The inner 0x4002 character-detail query: the page byte, <c>[u16 len]</c> character name, then the four
        /// raw bytes of <paramref name="extra"/>. CAPTURE_GATED: the page value and the four-byte trailer.
        /// </summary>
        public static Packet BuildCharDetail(byte page, string charName, uint extra, Encoding? encoding = null)
        {
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            return BuildCharDetail(page, WireText.Encode(charName, encoding, nameof(charName)), extra);
        }

        /// <summary>The character-detail query with the name as raw bytes.</summary>
        public static Packet BuildCharDetail(byte page, ReadOnlySpan<byte> charName, uint extra)
        {
            if (charName.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(page).String(charName).U32(extra);
            return new Packet { Opcode = InnerDetail, Body = writer.ToArray() };
        }

        /// <summary>The inner 0x4008 nickname search: the mode byte, then <c>[u16 len]</c> nickname (a null name is a zero length).</summary>
        public static Packet BuildNickSearch(byte mode, string nickname, Encoding? encoding = null)
        {
            if (nickname == null)
            {
                throw new ArgumentNullException(nameof(nickname));
            }
            return BuildNickSearch(mode, WireText.Encode(nickname, encoding, nameof(nickname)));
        }

        /// <summary>The nickname search with the nickname as raw bytes.</summary>
        public static Packet BuildNickSearch(byte mode, ReadOnlySpan<byte> nickname)
        {
            if (nickname.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(mode).String(nickname);
            return new Packet { Opcode = InnerNick, Body = writer.ToArray() };
        }

        /// <summary>
        /// The one-string search used for characters and guilds: the builder's opcode, one selector byte and
        /// the name. CAPTURE_GATED: the opcode and selector values at the send sites.
        /// </summary>
        public static Packet BuildNameSearch(ushort innerOpcode, byte selector, string name, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildNameSearch(innerOpcode, selector, WireText.Encode(name, encoding, nameof(name)));
        }

        /// <summary>The one-string search with the name as raw bytes.</summary>
        public static Packet BuildNameSearch(ushort innerOpcode, byte selector, ReadOnlySpan<byte> name)
        {
            if (name.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(selector).String(name);
            return new Packet { Opcode = innerOpcode, Body = writer.ToArray() };
        }

        /// <summary>
        /// The item search: the builder's opcode, one selector byte, the key, then the opcode re-appended as a
        /// u16. CAPTURE_GATED: the opcode, the selector and the width of the re-appended opcode (2 bytes assumed).
        /// </summary>
        public static Packet BuildItemSearch(ushort innerOpcode, byte selector, string key, Encoding? encoding = null)
        {
            if (key == null)
            {
                throw new ArgumentNullException(nameof(key));
            }
            return BuildItemSearch(innerOpcode, selector, WireText.Encode(key, encoding, nameof(key)));
        }

        /// <summary>The item search with the key as raw bytes.</summary>
        public static Packet BuildItemSearch(ushort innerOpcode, byte selector, ReadOnlySpan<byte> key)
        {
            if (key.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(selector).String(key).U16(innerOpcode);
            return new Packet { Opcode = innerOpcode, Body = writer.ToArray() };
        }

        /// <summary>
        /// The character item-page search: the builder's opcode, one selector byte and the character name, then
        /// the opcode as a u16 only when <paramref name="page7"/> is true. CAPTURE_GATED: the opcode, the selector
        /// and the re-appended opcode width.
        /// </summary>
        public static Packet BuildCharItemSearch(ushort innerOpcode, byte selector, string charName, bool page7, Encoding? encoding = null)
        {
            if (charName == null)
            {
                throw new ArgumentNullException(nameof(charName));
            }
            return BuildCharItemSearch(innerOpcode, selector, WireText.Encode(charName, encoding, nameof(charName)), page7);
        }

        /// <summary>The character item-page search with the name as raw bytes.</summary>
        public static Packet BuildCharItemSearch(ushort innerOpcode, byte selector, ReadOnlySpan<byte> charName, bool page7)
        {
            if (charName.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(selector).String(charName);
            if (page7)
            {
                writer.U16(innerOpcode);
            }
            return new Packet { Opcode = innerOpcode, Body = writer.ToArray() };
        }

        /// <summary>
        /// The siege-fortress page request: the builder's opcode, one selector byte and the eight raw bytes of
        /// <paramref name="value"/>. CAPTURE_GATED: the opcode, the selector and the eight-byte field.
        /// </summary>
        public static Packet BuildSiegeSearch(ushort innerOpcode, byte selector, ulong value)
        {
            BodyWriter writer = new BodyWriter();
            writer.U8(selector).U32((uint)value).U32((uint)(value >> 32));
            return new Packet { Opcode = innerOpcode, Body = writer.ToArray() };
        }

        /// <summary>The two-combo refresh: the builder's opcode, then the two bytes. CAPTURE_GATED: the opcode and both bytes.</summary>
        public static Packet BuildTwoKeyRefresh(ushort innerOpcode, byte first, byte second)
        {
            BodyWriter writer = new BodyWriter();
            writer.U8(first).U8(second);
            return new Packet { Opcode = innerOpcode, Body = writer.ToArray() };
        }

        /// <summary>
        /// Reads the 0x8002 user/character page: <c>[u8 result]</c>; result 2 reads one error byte and stops,
        /// otherwise <c>[u8 page]</c>. Page 1 is the field-by-field <see cref="UserPage"/>; every other page keeps
        /// its payload raw (CAPTURE_GATED). Bytes after page 1 are ignored.
        /// </summary>
        public static bool TryParsePageData(Packet packet, [NotNullWhen(true)] out PageDataResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPageData)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == 2)
            {
                if (!reader.TryU8(out byte code))
                {
                    error = "truncated error code";
                    return false;
                }
                result = new PageDataResult(status, true, code, 0, false, new UserPage(), Array.Empty<byte>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte page))
            {
                error = "truncated page number";
                return false;
            }
            if (page != 1)
            {
                reader.TryBytes(reader.Remaining, out byte[] payload);
                result = new PageDataResult(status, false, 0, page, false, new UserPage(), payload);
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte a) || !reader.TryString(out byte[] refCode) || !reader.TryString(out byte[] b) ||
                !reader.TryU8(out byte level) || !reader.TryU8(out byte maxLevel) || !TryU64(reader, out ulong exp) ||
                !reader.TryU32(out uint skillExp) || !reader.TryU16(out ushort strength) || !reader.TryU16(out ushort intellect) ||
                !TryU64(reader, out ulong gold) || !reader.TryU32(out uint skillPoints) || !reader.TryU16(out ushort j) ||
                !reader.TryU8(out byte hwanCount) || !reader.TryU32(out uint hp) || !reader.TryU32(out uint mp) ||
                !reader.TryString(out byte[] regionName) || !reader.TryU16(out ushort region) || !TryF32(reader, out float posX) ||
                !TryF32(reader, out float posY) || !TryF32(reader, out float posZ) || !reader.TryU8(out byte s) ||
                !reader.TryU16(out ushort t) || !reader.TryU32(out uint u) || !reader.TryString(out byte[] lastLogout) ||
                !reader.TryString(out byte[] w) || !reader.TryString(out byte[] x) || !reader.TryU8(out byte y) ||
                !reader.TryU8(out byte z) || !reader.TryU32(out uint aa) || !reader.TryU32(out uint ab) ||
                !reader.TryU32(out uint ac))
            {
                error = "truncated page-1 field";
                return false;
            }
            UserPage user = new UserPage(a, refCode, b, level, maxLevel, exp, skillExp, strength, intellect, gold, skillPoints, j,
                hwanCount, hp, mp, regionName, region, posX, posY, posZ, s, t, u, lastLogout, w, x, y, z, aa, ab, ac);
            result = new PageDataResult(status, false, 0, page, true, user, Array.Empty<byte>());
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x8008 nickname page: <c>[u8 result]</c>; result 2 reads one error byte and clears the page,
        /// otherwise <c>[u8 flag][u16 shard]</c>, a continuation byte, then per entry a 0xC0 record and the next
        /// continuation byte, until a zero flag. Each record is a 128-byte name and a 64-byte nickname, both
        /// NUL-terminated. Bytes after the final flag are ignored.
        /// </summary>
        public static bool TryParseNickPage(Packet packet, [NotNullWhen(true)] out NickPageResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpNickPage)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == 2)
            {
                if (!reader.TryU8(out byte code))
                {
                    error = "truncated error code";
                    return false;
                }
                result = new NickPageResult(status, true, code, 0, 0, new List<NickEntry>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte flag) || !reader.TryU16(out ushort shard))
            {
                error = "truncated page header";
                return false;
            }
            List<NickEntry> entries = new List<NickEntry>();
            if (!reader.TryU8(out byte more))
            {
                error = "truncated entry flag";
                return false;
            }
            while (more != 0)
            {
                if (!reader.TryBytes(NickRecordBytes, out byte[] raw))
                {
                    error = "truncated 192-byte record";
                    return false;
                }
                entries.Add(new NickEntry(FixedText(raw, 0, NickNameBytes), FixedText(raw, NickNameBytes, NickNickBytes)));
                if (!reader.TryU8(out more))
                {
                    error = "truncated continuation byte";
                    return false;
                }
            }
            result = new NickPageResult(status, false, 0, flag, shard, entries);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x800C item page: <c>[u8 result]</c>; result 2 reads one error byte, otherwise two header
        /// bytes and a continuation byte, then per entry a 23-byte record and the next continuation byte, until a
        /// zero flag. The record layout is CAPTURE_GATED and stays raw. Bytes after the final flag are ignored.
        /// </summary>
        public static bool TryParseItemPage(Packet packet, [NotNullWhen(true)] out ItemPageResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpItemPage)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == 2)
            {
                if (!reader.TryU8(out byte code))
                {
                    error = "truncated error code";
                    return false;
                }
                result = new ItemPageResult(status, true, code, 0, 0, new List<byte[]>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte first) || !reader.TryU8(out byte second) || !reader.TryU8(out byte more))
            {
                error = "truncated page header";
                return false;
            }
            List<byte[]> records = new List<byte[]>();
            while (more != 0)
            {
                if (!reader.TryBytes(ItemRecordBytes, out byte[] raw))
                {
                    error = "truncated 23-byte record";
                    return false;
                }
                records.Add(raw);
                if (!reader.TryU8(out more))
                {
                    error = "truncated continuation byte";
                    return false;
                }
            }
            result = new ItemPageResult(status, false, 0, first, second, records);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0x8010 union page: <c>[u8 result]</c>; result 2 reads one error byte, otherwise a flag byte.
        /// Only flag 1 runs the union parser: the name, a u16, eight bytes, a u32 member count and its members, a
        /// second u32 count and its u32 records, the siege flags and their entries. Bytes after the last entry are
        /// ignored.
        /// </summary>
        public static bool TryParseUnionPage(Packet packet, [NotNullWhen(true)] out UnionPageResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpUnionPage)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == 2)
            {
                if (!reader.TryU8(out byte code))
                {
                    error = "truncated error code";
                    return false;
                }
                result = new UnionPageResult(status, true, code, 0, false, Array.Empty<byte>(), 0, 0, 0,
                    new List<UnionMember>(), new List<uint>(), 0, new List<UnionSiegeEntry>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte flag))
            {
                error = "truncated flag byte";
                return false;
            }
            if (flag != 1)
            {
                result = new UnionPageResult(status, false, 0, flag, false, Array.Empty<byte>(), 0, 0, 0,
                    new List<UnionMember>(), new List<uint>(), 0, new List<UnionSiegeEntry>());
                error = null;
                return true;
            }
            if (!reader.TryString(out byte[] unionName) || !reader.TryU16(out ushort field) ||
                !TryU64(reader, out ulong value) || !reader.TryU32(out uint memberCount))
            {
                error = "truncated union header";
                return false;
            }
            List<UnionMember> members = new List<UnionMember>();
            for (uint i = 0; i < memberCount; i++)
            {
                if (!reader.TryString(out byte[] name) || !reader.TryU8(out byte rank))
                {
                    error = "truncated union member";
                    return false;
                }
                members.Add(new UnionMember(name, rank));
            }
            if (!reader.TryU32(out uint count))
            {
                error = "truncated second list count";
                return false;
            }
            List<uint> records = new List<uint>();
            for (uint i = 0; i < count; i++)
            {
                if (!reader.TryU32(out uint value32))
                {
                    error = "truncated second list record";
                    return false;
                }
                records.Add(value32);
            }
            if (!reader.TryU8(out byte siegeFlags))
            {
                error = "truncated siege flags byte";
                return false;
            }
            if (!reader.TryU32(out uint entries))
            {
                error = "truncated siege entry count";
                return false;
            }
            List<UnionSiegeEntry> siegeEntries = new List<UnionSiegeEntry>();
            for (uint i = 0; i < entries; i++)
            {
                if (!reader.TryU8(out byte kind) || !reader.TryString(out byte[] text))
                {
                    error = "truncated siege entry";
                    return false;
                }
                siegeEntries.Add(new UnionSiegeEntry(kind, text));
            }
            result = new UnionPageResult(status, false, 0, flag, true, unionName, field, value, memberCount, members,
                records, siegeFlags, siegeEntries);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB203 relay failure: <c>[u8 kind][u16 body id][u16 inner opcode]</c>. A first byte other
        /// than 02 is refused. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParseRelayError(Packet packet, [NotNullWhen(true)] out RelayError? result,
            [NotNullWhen(false)] out string? error)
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
            if (!reader.TryU8(out byte kind) || !reader.TryU16(out ushort bodyId) || !reader.TryU16(out ushort opcode))
            {
                error = "truncated 0xb203 failure body";
                return false;
            }
            if (kind != 0x02)
            {
                error = "0xb203 body is not a relay failure (first byte is not 02)";
                return false;
            }
            result = new RelayError(bodyId, opcode);
            error = null;
            return true;
        }

        /// <summary>The union rank text: 1 Commander, 2 Vice Commander, 4 Officer, 8 Manufacturer, 0x10 Tamer, 0x20 Engineer, else Unknown.</summary>
        public static string UnionRankName(byte rank)
        {
            switch (rank)
            {
                case 1:
                    return "Commander";
                case 2:
                    return "Vice Commander";
                case 4:
                    return "Officer";
                case 8:
                    return "Manufacturer";
                case 0x10:
                    return "Tamer";
                case 0x20:
                    return "Engineer";
                default:
                    return "Unknown";
            }
        }

        private static bool TryF32(BodyReader reader, out float value)
        {
            value = 0;
            if (!reader.TryU32(out uint bits))
            {
                return false;
            }
            value = BitConverter.Int32BitsToSingle(unchecked((int)bits));
            return true;
        }

        private static bool TryU64(BodyReader reader, out ulong value)
        {
            value = 0;
            if (!reader.TryU32(out uint low) || !reader.TryU32(out uint high))
            {
                return false;
            }
            value = low | ((ulong)high << 32);
            return true;
        }

        private static byte[] FixedText(byte[] raw, int offset, int width)
        {
            int length = 0;
            while (length < width && offset + length < raw.Length && raw[offset + length] != 0)
            {
                length++;
            }
            byte[] value = new byte[length];
            Array.Copy(raw, offset, value, 0, length);
            return value;
        }
    }
}

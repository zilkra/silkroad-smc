using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrUserData
{
    /// <summary>
    /// The SR_UserData plugin of the console (the shard user-data browser), as a pure codec: the relayed
    /// requests (every one only reads) and the answers, plus the relay failure. The shared vectors in
    /// <c>vectors/&lt;game build&gt;/sr_user_data.txt</c> pin every message.
    /// <para>
    /// Every request is relayed to a shard manager: the builders return the inner message and the caller
    /// sends it to the shard body. The inner opcode is a literal at every retail send site and is fixed in each
    /// builder; no builder takes an opcode.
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

        /// <summary>The inner opcode of the trijob ranking request (SR_UserData.dll FUN_1001c000).</summary>
        public const ushort InnerRanking = 0x400c;

        /// <summary>The inner opcode of the fortress / union request (SR_UserData.dll FUN_10019a90).</summary>
        public const ushort InnerSiege = 0x4010;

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
        /// The inner 0x4001 history-by-serial query (SR_UserData.dll FUN_10010380 and FUN_10013a30): the bytes 4 and 0,
        /// four strings in the order "SMC", "", "", serial, then the u32 0x32. The serial is the decimal text of a u64.
        /// The older builder put the serial first and "SMC" last; the shard reads the serial from the fourth string.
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
            writer.U8(4).U8(0).String(new byte[] { (byte)'S', (byte)'M', (byte)'C' }).String(Array.Empty<byte>())
                .String(Array.Empty<byte>()).String(serial).U32(0x32);
            return new Packet { Opcode = InnerHistory, Body = writer.ToArray() };
        }

        /// <summary>
        /// The inner 0x4002 page requests: the page byte, the name as <c>[u16 len]</c>, then a tail that depends on the
        /// page. Pages 1, 5, 6, 9 take a character name, 8, 0xc a guild name, 2, 3, 4, 0xe a character name (the "target"
        /// combo), all with no tail. Page 7 (character name) and page 0xb (guild name, the guild storage page) carry the
        /// u32 0. Page 0xa ("Show Detail Information") carries <paramref name="extra"/>, the item data of the selected
        /// list row, which is not decoded. Any other page gives an empty packet, and so does a non-zero
        /// <paramref name="extra"/> for a page that does not take it. The older builder always appended four bytes.
        /// </summary>
        public static Packet BuildCharDetail(byte page, string name, uint extra, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            return BuildCharDetail(page, WireText.Encode(name, encoding, nameof(name)), extra);
        }

        /// <summary>The page request with the name as raw bytes.</summary>
        public static Packet BuildCharDetail(byte page, ReadOnlySpan<byte> name, uint extra)
        {
            bool tail;
            switch (page)
            {
                case 1: case 2: case 3: case 4: case 5: case 6: case 8: case 9: case 0xc: case 0xe:
                    if (extra != 0)
                    {
                        return new Packet();
                    }
                    tail = false;
                    break;
                case 7: case 0xb:
                    if (extra != 0)
                    {
                        return new Packet();
                    }
                    tail = true;
                    break;
                case 0xa:
                    tail = true;
                    break;
                default:
                    return new Packet();
            }
            if (name.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(page).String(name);
            if (tail)
            {
                writer.U32(extra);
            }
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
        /// The fortress / union request (SR_UserData.dll FUN_10019a90): 0x4010, the byte 1 (the shard's "QueryTarget",
        /// 1 = fortress), then the u32 item data of the fortress combo. The plugin refuses a zero locally.
        /// </summary>
        public static Packet BuildSiegeSearch(uint fortressId)
        {
            BodyWriter writer = new BodyWriter();
            writer.U8(1).U32(fortressId);
            return new Packet { Opcode = InnerSiege, Body = writer.ToArray() };
        }

        /// <summary>The trijob ranking request (SR_UserData.dll FUN_1001c000): 0x400c, then the two combo bytes.</summary>
        public static Packet BuildTwoKeyRefresh(byte first, byte second)
        {
            BodyWriter writer = new BodyWriter();
            writer.U8(first).U8(second);
            return new Packet { Opcode = InnerRanking, Body = writer.ToArray() };
        }

        /// <summary>
        /// Reads the 0x8002 user/character page: <c>[u8 result]</c>; result 2 reads one error byte and stops,
        /// otherwise <c>[u8 page]</c>. Page 1 is the field-by-field <see cref="UserPage"/>; every other page keeps
        /// its payload raw (unconfirmed). Bytes after page 1 are ignored.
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
        /// zero flag. The record layout is unconfirmed and stays raw. Bytes after the final flag are ignored.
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
                result = new UnionPageResult(status, true, code, 0, false, Array.Empty<byte>(), 0, 0, Array.Empty<byte>(), 0, 0,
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
                result = new UnionPageResult(status, false, 0, flag, false, Array.Empty<byte>(), 0, 0, Array.Empty<byte>(), 0, 0,
                    new List<UnionMember>(), new List<uint>(), 0, new List<UnionSiegeEntry>());
                error = null;
                return true;
            }
            if (!reader.TryString(out byte[] unionName) || !reader.TryU16(out ushort field) ||
                !TryU64(reader, out ulong value) || !reader.TryString(out byte[] introduction) ||
                !reader.TryU8(out byte introductionFlag) || !reader.TryU32(out uint memberCount))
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
            for (uint i = 0; i < entries && reader.Remaining > 0; i++)   // the server may send fewer than it announces
            {
                if (!reader.TryU8(out byte kind) || !reader.TryString(out byte[] text))
                {
                    error = "truncated siege entry";
                    return false;
                }
                siegeEntries.Add(new UnionSiegeEntry(kind, text));
            }
            result = new UnionPageResult(status, false, 0, flag, true, unionName, field, value, introduction,
                introductionFlag, memberCount, members,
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

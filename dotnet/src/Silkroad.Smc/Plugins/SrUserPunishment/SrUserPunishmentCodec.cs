using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrUserPunishment
{
    /// <summary>
    /// The SR_UserPunishment plugin of the console (the account/user block console), as a pure codec: two queries,
    /// the register/update request and the three answers. The shared vectors in
    /// <c>vectors/&lt;game build&gt;/sr_user_punishment.txt</c> pin every message.
    /// <para>
    /// The register/update request is an inner 0x7408 message; retail sends it as 0x600D framing, so the caller
    /// wraps it with <see cref="MassiveFrames"/>. The two queries are plain single frames.
    /// </para>
    /// </summary>
    public static class SrUserPunishmentCodec
    {
        /// <summary>The inner opcode of the register/update request.</summary>
        public const ushort OpInnerPunishmentChange = 0x7408;

        /// <summary>The punishment query request.</summary>
        public const ushort OpPunishmentQuery = 0x7407;

        /// <summary>The user-list query request.</summary>
        public const ushort OpUserListQuery = 0x7405;

        /// <summary>The punishment list answer.</summary>
        public const ushort OpPunishmentList = 0xb407;

        /// <summary>The register/update answer.</summary>
        public const ushort OpPunishmentResult = 0xb408;

        /// <summary>The user-list page answer.</summary>
        public const ushort OpUserListPage = 0xb406;

        /// <summary>The punishment list result byte whose body is parsed.</summary>
        public const byte PunishmentListOk = 1;

        /// <summary>The user jid that means "cannot find user".</summary>
        public const uint PunishmentNoUserJid = 0xffffffffu;

        /// <summary>The 0xB408 first byte that means the job finished.</summary>
        public const byte PunishmentJobDone = 1;

        /// <summary>The 0xB408 second byte of a register result.</summary>
        public const byte PunishmentJobRegister = 0;

        /// <summary>The 0xB408 second byte of an update result.</summary>
        public const byte PunishmentJobUpdate = 1;

        /// <summary>The 0xB406 status byte that is followed by a page of rows.</summary>
        public const byte UserListPageCheck = 1;

        /// <summary>The 0xB407 record length, fixed by the export.</summary>
        public const int PunishmentRecordBytes = 0x84c;

        /// <summary>The 0xB406 record length, fixed by the export.</summary>
        public const int UserListRecordBytes = 0xa5;

        /// <summary>The "user id is under 128 bytes" limit of the console's search box.</summary>
        public const int MaxUserIdBytes = 0x80;

        private const int DateBytes = 16;
        private const int MassiveChunk = 4090;
        private const ushort OpMassiveFrame = 0x600d;

        /// <summary>
        /// The inner 0x7408 register/update request:
        /// <c>[u8 job][u32 serial][u32 user jid][u8 block type][u16 len]template[u16 shard]</c>,
        /// five <c>[u16 len]</c> strings, then four 16-byte date-time blocks. A string over the u16 length or a date
        /// block that is not 16 bytes gives an empty packet.
        /// </summary>
        public static Packet BuildPunishmentChange(PunishmentChange change)
        {
            if (change == null)
            {
                throw new ArgumentNullException(nameof(change));
            }
            BodyWriter writer = new BodyWriter();
            writer.U8(change.Job).U32(change.SerialNo).U32(change.UserJid).U8(change.BlockType);
            if (!TryString(writer, change.TemplateText))
            {
                return new Packet();
            }
            writer.U16(change.ShardId);
            if (!TryString(writer, change.Text1) || !TryString(writer, change.Text2) || !TryString(writer, change.Text3) ||
                !TryString(writer, change.Text4) || !TryString(writer, change.Text5))
            {
                return new Packet();
            }
            if (change.Dates == null || change.Dates.Length != 4)
            {
                return new Packet();
            }
            foreach (byte[] date in change.Dates)
            {
                if (date == null || date.Length != DateBytes)
                {
                    return new Packet();
                }
                writer.Bytes(date);
            }
            return new Packet { Opcode = OpInnerPunishmentChange, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x600D frames of an inner message: an announce <c>[01][u16 chunks][u16 inner opcode]</c>, then one data
        /// frame <c>[00][up to 4090 bytes]</c> per chunk. An empty body gives the announce of zero chunks and nothing
        /// else; more than 65535 chunks gives no frames at all.
        /// </summary>
        public static IReadOnlyList<Packet> MassiveFrames(Packet inner)
        {
            if (inner == null)
            {
                throw new ArgumentNullException(nameof(inner));
            }
            List<Packet> frames = new List<Packet>();
            int size = inner.Body.Length;
            int chunks = size == 0 ? 0 : (size + MassiveChunk - 1) / MassiveChunk;
            if (chunks > 0xffff)
            {
                return frames;
            }
            frames.Add(new Packet
            {
                Opcode = OpMassiveFrame,
                Body = new BodyWriter().U8(1).U16((ushort)chunks).U16(inner.Opcode).ToArray()
            });
            for (int i = 0; i < chunks; i++)
            {
                int start = i * MassiveChunk;
                int length = Math.Min(MassiveChunk, size - start);
                BodyWriter data = new BodyWriter().U8(0);
                data.Bytes(new ReadOnlySpan<byte>(inner.Body, start, length));
                frames.Add(new Packet { Opcode = OpMassiveFrame, Body = data.ToArray() });
            }
            return frames;
        }

        /// <summary>The 0x7407 punishment query: one <c>[u16 len]</c> user id. A user id over 65535 bytes gives an empty packet.</summary>
        public static Packet BuildPunishmentQuery(string userId)
        {
            if (userId == null)
            {
                throw new ArgumentNullException(nameof(userId));
            }
            return BuildPunishmentQuery(Encoding.UTF8.GetBytes(userId));
        }

        /// <summary>The punishment query with the user id as raw bytes.</summary>
        public static Packet BuildPunishmentQuery(ReadOnlySpan<byte> userId)
        {
            BodyWriter writer = new BodyWriter();
            if (userId.Length > 0xffff)
            {
                return new Packet();
            }
            writer.String(userId);
            return new Packet { Opcode = OpPunishmentQuery, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7405 user-list query: <c>[u8 flag][u16 len]query</c>. CAPTURE_GATED: the leading byte's meaning and
        /// value are not visible in the export. A query over 65535 bytes gives an empty packet.
        /// </summary>
        public static Packet BuildUserListQuery(byte flag, string query)
        {
            if (query == null)
            {
                throw new ArgumentNullException(nameof(query));
            }
            return BuildUserListQuery(flag, Encoding.UTF8.GetBytes(query));
        }

        /// <summary>The user-list query with the query as raw bytes.</summary>
        public static Packet BuildUserListQuery(byte flag, ReadOnlySpan<byte> query)
        {
            if (query.Length > 0xffff)
            {
                return new Packet();
            }
            BodyWriter writer = new BodyWriter().U8(flag);
            writer.String(query);
            return new Packet { Opcode = OpUserListQuery, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 16-byte date-time block the request and the answer record share: an ODBC timestamp, six u16 (year,
        /// month, day, hour, minute, second) then a zero u32 fraction.
        /// </summary>
        public static byte[] MakeDate16(ushort year, ushort month, ushort day, ushort hour, ushort minute, ushort second)
        {
            byte[] date = new byte[DateBytes];
            ushort[] fields = { year, month, day, hour, minute, second };
            for (int i = 0; i < fields.Length; i++)
            {
                date[2 * i] = (byte)fields[i];
                date[2 * i + 1] = (byte)(fields[i] >> 8);
            }
            return date;
        }

        /// <summary>
        /// The update (job 1) that lifts a punishment: every field is copied from the record, the template slot takes
        /// the executor (as at register time), and the block end time (the third date) is replaced by
        /// <paramref name="now"/>.
        /// </summary>
        public static PunishmentChange BuildLiftChange(PunishmentRecord record, byte[] now)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (now == null)
            {
                throw new ArgumentNullException(nameof(now));
            }
            PunishmentChange change = new PunishmentChange
            {
                Job = 1,
                SerialNo = record.SerialNo,
                UserJid = record.UserJid,
                BlockType = record.BlockType,
                TemplateText = Copy(record.Executor),
                ShardId = record.ShardId,
                Text1 = Copy(record.CharName),
                Text2 = Copy(record.CharInfo),
                Text3 = Copy(record.PosInfo),
                Text4 = Copy(record.Guide),
                Text5 = Copy(record.Description)
            };
            change.Dates = new[] { Copy(record.Dates[0]), Copy(record.Dates[1]), Copy(now), Copy(record.Dates[3]) };
            return change;
        }

        /// <summary>
        /// Reads the 0xB407 punishment list: <c>[u8 result]</c>; when it is 1, <c>[u32 user jid]</c>; when that is
        /// not <see cref="PunishmentNoUserJid"/>, five <c>[u16 len]</c> strings, then <c>[u8 more]</c> and per row a
        /// 0x84C record followed by the next continuation byte, until a zero flag. Trailing bytes are ignored.
        /// </summary>
        public static bool TryParsePunishmentList(Packet packet, [NotNullWhen(true)] out PunishmentListResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPunishmentList)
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
            byte[][] text = EmptyText();
            List<PunishmentRecord> records = new List<PunishmentRecord>();
            if (status != PunishmentListOk)
            {
                result = new PunishmentListResult(status, 0, text, records);
                error = null;
                return true;
            }
            if (!reader.TryU32(out uint userJid))
            {
                error = "truncated user jid";
                return false;
            }
            if (userJid == PunishmentNoUserJid)
            {
                result = new PunishmentListResult(status, userJid, text, records);
                error = null;
                return true;
            }
            for (int i = 0; i < text.Length; i++)
            {
                if (!reader.TryString(out text[i]))
                {
                    error = "truncated user field string";
                    return false;
                }
            }
            if (!reader.TryU8(out byte more))
            {
                error = "truncated continuation flag";
                return false;
            }
            while (more != 0)
            {
                if (!reader.TryBytes(PunishmentRecordBytes, out byte[] raw))
                {
                    error = "truncated punishment record";
                    return false;
                }
                byte recordStatus = raw[0x84b];
                records.Add(DecodePunishmentRecord(raw, recordStatus));
                if (!reader.TryU8(out more))
                {
                    error = "truncated continuation flag";
                    return false;
                }
            }
            result = new PunishmentListResult(status, userJid, text, records);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB408 register/update result: <c>[u8 a][u8 b]</c>, then a third byte when <c>a</c> is not 1.
        /// </summary>
        public static bool TryParsePunishmentResult(Packet packet, [NotNullWhen(true)] out PunishmentResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpPunishmentResult)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte a) || !reader.TryU8(out byte b))
            {
                error = "truncated result";
                return false;
            }
            byte reason = 0;
            bool hasReason = false;
            if (a != PunishmentJobDone)
            {
                if (!reader.TryU8(out reason))
                {
                    error = "truncated failure reason";
                    return false;
                }
                hasReason = true;
            }
            result = new PunishmentResult(a, b, reason, hasReason);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB406 user-list page: <c>[u8 status]</c>; only status 1 reads a continuation byte and then
        /// (0xA5 record, continuation byte)*, until a zero flag. Any other status ends the body there. Trailing bytes
        /// are ignored.
        /// </summary>
        public static bool TryParseUserListPage(Packet packet, [NotNullWhen(true)] out PunishmentUserListResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpUserListPage)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated status byte";
                return false;
            }
            List<UserListRow> rows = new List<UserListRow>();
            if (status != UserListPageCheck)
            {
                result = new PunishmentUserListResult(status, rows);
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte more))
            {
                error = "truncated continuation flag";
                return false;
            }
            while (more != 0)
            {
                if (!reader.TryBytes(UserListRecordBytes, out byte[] raw))
                {
                    error = "truncated user record";
                    return false;
                }
                byte blockState = raw[0x84];
                int end = 4;
                while (end < raw.Length && raw[end] != 0)
                {
                    end++;
                }
                byte[] userId = new byte[end - 4];
                Array.Copy(raw, 4, userId, 0, userId.Length);
                rows.Add(new UserListRow(userId, blockState, raw));
                if (!reader.TryU8(out more))
                {
                    error = "truncated continuation flag";
                    return false;
                }
            }
            result = new PunishmentUserListResult(status, rows);
            error = null;
            return true;
        }

        /// <summary>The <c>list --json</c> line (no trailing newline): the status, then each row's user, block and raw bytes.</summary>
        public static string UserListJson(PunishmentUserListResult result)
        {
            if (result == null)
            {
                throw new ArgumentNullException(nameof(result));
            }
            StringBuilder json = new StringBuilder();
            json.Append("{\"plugin\":\"sr-user-punishment\",\"verb\":\"list\",\"opcode\":\"0xb406\",\"status\":")
                .Append(result.Status.ToString(CultureInfo.InvariantCulture))
                .Append(",\"rows\":[");
            for (int i = 0; i < result.Rows.Count; i++)
            {
                if (i > 0)
                {
                    json.Append(',');
                }
                UserListRow row = result.Rows[i];
                json.Append("{\"user\":").Append(JsonString(row.UserId))
                    .Append(",\"block\":").Append(row.BlockState.ToString(CultureInfo.InvariantCulture))
                    .Append(",\"raw\":\"").Append(Hex(row.Raw)).Append("\"}");
            }
            json.Append("]}");
            return json.ToString();
        }

        /// <summary>The human text for a 0xB408 failure reason; an empty string for any reason the export does not name.</summary>
        public static string PunishmentReasonText(byte reason)
        {
            switch (reason)
            {
                case 1: return "db error";
                case 2: return "user already blocked";
                case 3: return "invalid serialno";
                case 4: return "invalid job";
                default: return "";
            }
        }

        /// <summary>The human text for a punishment job byte; an empty string for anything the export does not name.</summary>
        public static string PunishmentJobText(byte job)
        {
            switch (job)
            {
                case 0: return "register";
                case 1: return "update";
                default: return "";
            }
        }

        /// <summary>The human text for a 0xB407 record status; an empty string for anything the export does not name.</summary>
        public static string PunishmentStatusText(byte status)
        {
            switch (status)
            {
                case 0: return "executing";
                case 1: return "deleted for update";
                case 2: return "updated";
                case 4: return "expired";
                default: return "";
            }
        }

        private static bool TryString(BodyWriter writer, byte[]? value)
        {
            if (value == null || value.Length > 0xffff)
            {
                return false;
            }
            writer.String(value);
            return true;
        }

        private static byte[] Copy(byte[] value)
        {
            byte[] copy = new byte[value.Length];
            Array.Copy(value, copy, value.Length);
            return copy;
        }

        private static byte[][] EmptyText()
        {
            byte[][] text = new byte[5][];
            for (int i = 0; i < text.Length; i++)
            {
                text[i] = Array.Empty<byte>();
            }
            return text;
        }

        private static PunishmentRecord DecodePunishmentRecord(byte[] raw, byte status)
        {
            if (raw.Length != PunishmentRecordBytes)
            {
                return new PunishmentRecord(status, raw, 0, 0, 0, Array.Empty<byte>(), 0, Array.Empty<byte>(),
                    Array.Empty<byte>(), Array.Empty<byte>(), Array.Empty<byte>(), Array.Empty<byte>(), NewDates());
            }
            byte[][] dates = NewDates();
            for (int i = 0; i < 4; i++)
            {
                Array.Copy(raw, 0x80b + DateBytes * i, dates[i], 0, DateBytes);
            }
            return new PunishmentRecord(
                status,
                raw,
                Le32At(raw, 0),
                Le32At(raw, 4),
                raw[8],
                CStr(raw, 9, 128),
                (ushort)(raw[0x89] | (raw[0x8a] << 8)),
                CStr(raw, 0x8b, 64),
                CStr(raw, 0xcb, 256),
                CStr(raw, 0x1cb, 64),
                CStr(raw, 0x20b, 512),
                CStr(raw, 0x40b, 1024),
                dates);
        }

        private static byte[][] NewDates()
        {
            byte[][] dates = new byte[4][];
            for (int i = 0; i < dates.Length; i++)
            {
                dates[i] = new byte[DateBytes];
            }
            return dates;
        }

        private static uint Le32At(byte[] bytes, int offset) =>
            (uint)(bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24));

        private static byte[] CStr(byte[] bytes, int offset, int max)
        {
            int length = 0;
            while (length < max && bytes[offset + length] != 0)
            {
                length++;
            }
            byte[] value = new byte[length];
            Array.Copy(bytes, offset, value, 0, length);
            return value;
        }

        private static string Hex(byte[] bytes)
        {
            const string digits = "0123456789abcdef";
            StringBuilder text = new StringBuilder(bytes.Length * 3);
            for (int i = 0; i < bytes.Length; i++)
            {
                if (i > 0)
                {
                    text.Append(' ');
                }
                text.Append(digits[bytes[i] >> 4]).Append(digits[bytes[i] & 0xf]);
            }
            return text.ToString();
        }

        private static string JsonString(byte[] value)
        {
            const string digits = "0123456789abcdef";
            StringBuilder text = new StringBuilder("\"", value.Length + 2);
            int i = 0;
            while (i < value.Length)
            {
                byte c = value[i];
                if (c == '"' || c == '\\')
                {
                    text.Append('\\').Append((char)c);
                    i++;
                }
                else if (c < 0x20 || c == 0x7f)
                {
                    AppendEscape(text, digits, c);
                    i++;
                }
                else if (c < 0x80)
                {
                    text.Append((char)c);
                    i++;
                }
                else
                {
                    int length = 0;
                    if (c >= 0xc2 && c <= 0xdf)
                    {
                        length = 2;
                    }
                    else if (c >= 0xe0 && c <= 0xef)
                    {
                        length = 3;
                    }
                    else if (c >= 0xf0 && c <= 0xf4)
                    {
                        length = 4;
                    }
                    bool ok = length != 0 && i + length <= value.Length;
                    for (int k = 1; ok && k < length; k++)
                    {
                        ok = (value[i + k] & 0xc0) == 0x80;
                    }
                    if (ok && length == 3)
                    {
                        byte c1 = value[i + 1];
                        ok = !((c == 0xe0 && c1 < 0xa0) || (c == 0xed && c1 > 0x9f));
                    }
                    else if (ok && length == 4)
                    {
                        byte c1 = value[i + 1];
                        ok = !((c == 0xf0 && c1 < 0x90) || (c == 0xf4 && c1 > 0x8f));
                    }
                    if (ok)
                    {
                        text.Append(Encoding.UTF8.GetString(value, i, length));
                        i += length;
                    }
                    else
                    {
                        AppendEscape(text, digits, c);
                        i++;
                    }
                }
            }
            text.Append('"');
            return text.ToString();
        }

        private static void AppendEscape(StringBuilder text, string digits, byte c) =>
            text.Append("\\u00").Append(digits[c >> 4]).Append(digits[c & 0xf]);
    }
}

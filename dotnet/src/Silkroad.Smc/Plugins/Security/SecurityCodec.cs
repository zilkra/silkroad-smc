using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.Security
{
    /// <summary>
    /// The Security plugin of the console (the account and permission manager), as a pure codec: the description-page
    /// requests (0x7300, 0x7301, 0x7304, 0x7305, 0x7307), the user-page requests (0x7400 to 0x7403), their answers
    /// and the 0x3306 refresh push. The shared vectors in <c>vectors/&lt;game build&gt;/security.txt</c> pin every
    /// message.
    /// <para>
    /// Nothing here relays through another shard: every request goes straight to the plugin's own connection. The
    /// field widths and orders that the console export lost are taken from the server's readers and are not confirmed
    /// against a server; the builders use the widths those readers show.
    /// </para>
    /// <para>
    /// The 518-byte user record is kept raw and read only through the read-only accessors of <see cref="UserRecord"/>
    /// at the offsets the console uses. It carries a password hash, so it must never be printed or logged.
    /// </para>
    /// </summary>
    public static class SecurityCodec
    {
        /// <summary>The add-description request: 0x7300.</summary>
        public const ushort OpAddDescription = 0x7300;

        /// <summary>The delete-description request: 0x7301.</summary>
        public const ushort OpDeleteDescription = 0x7301;

        /// <summary>The assign-description request: 0x7304.</summary>
        public const ushort OpAssignDescription = 0x7304;

        /// <summary>The unassign-description request: 0x7305.</summary>
        public const ushort OpUnassignDescription = 0x7305;

        /// <summary>The edit-description request: 0x7307.</summary>
        public const ushort OpEditDescription = 0x7307;

        /// <summary>The user query request: 0x7400.</summary>
        public const ushort OpQueryUsers = 0x7400;

        /// <summary>The add-user request: 0x7401.</summary>
        public const ushort OpAddUser = 0x7401;

        /// <summary>The delete-user request: 0x7402.</summary>
        public const ushort OpDeleteUser = 0x7402;

        /// <summary>The change-user request (password and group share the opcode): 0x7403.</summary>
        public const ushort OpChangeUser = 0x7403;

        /// <summary>The add-description answer: 0xB300.</summary>
        public const ushort OpAddDescriptionResult = 0xb300;

        /// <summary>The delete-description answer: 0xB301.</summary>
        public const ushort OpDeleteDescriptionResult = 0xb301;

        /// <summary>The assign-description answer: 0xB304.</summary>
        public const ushort OpAssignDescriptionResult = 0xb304;

        /// <summary>The unassign-description answer: 0xB305.</summary>
        public const ushort OpUnassignDescriptionResult = 0xb305;

        /// <summary>The edit-description answer: 0xB307.</summary>
        public const ushort OpEditDescriptionResult = 0xb307;

        /// <summary>The "security description data refreshed" push: 0x3306.</summary>
        public const ushort OpDescriptionRefreshed = 0x3306;

        /// <summary>The user page answer: 0xB400.</summary>
        public const ushort OpUserList = 0xb400;

        /// <summary>The add-user answer: 0xB401.</summary>
        public const ushort OpAddUserResult = 0xb401;

        /// <summary>The delete-user answer: 0xB402.</summary>
        public const ushort OpDeleteUserResult = 0xb402;

        /// <summary>The change-user answer: 0xB403.</summary>
        public const ushort OpChangeUserResult = 0xb403;

        /// <summary>The result byte shared by the user answers that means failure, followed by one error code.</summary>
        public const byte ResultFailure = 2;

        /// <summary>The size of the console-user record in both directions.</summary>
        public const int UserRecordSize = 0x206;

        /// <summary>The account id at offset 0 of a user record, a u32.</summary>
        public const int RecordJid = 0x000;

        /// <summary>The user id at offset 4 of a user record, a 128-byte buffer.</summary>
        public const int RecordUserId = 0x004;

        /// <summary>The password hash at offset 0x84 of a user record, a 32-byte buffer.</summary>
        public const int RecordPassword = 0x084;

        /// <summary>The display name at offset 0xA4 of a user record, a 16-byte buffer.</summary>
        public const int RecordName = 0x0a4;

        /// <summary>The first security string at offset 0xB4 of a user record, a 32-byte buffer.</summary>
        public const int RecordSecurityString1 = 0x0b4;

        /// <summary>The second security string at offset 0xD4 of a user record, a 32-byte buffer.</summary>
        public const int RecordSecurityString2 = 0x0d4;

        /// <summary>The organisation at offset 0xF4 of a user record, a 128-byte buffer.</summary>
        public const int RecordOrganization = 0x0f4;

        /// <summary>The role at offset 0x174 of a user record, a 128-byte buffer.</summary>
        public const int RecordRole = 0x174;

        /// <summary>The primary security level at offset 0x1F4 of a user record.</summary>
        public const int RecordPrimarySecurity = 0x1f4;

        /// <summary>The content security level at offset 0x1F5 of a user record.</summary>
        public const int RecordContentSecurity = 0x1f5;

        /// <summary>The address at offset 0x1F6 of a user record, a 16-byte buffer.</summary>
        public const int RecordIp = 0x1f6;

        /// <summary>The console's limit for a description name.</summary>
        public const int MaxDescriptionName = 64;

        /// <summary>The console's limit for a description text.</summary>
        public const int MaxDescriptionText = 256;

        /// <summary>The console's limit for the user query text.</summary>
        public const int MaxQueryText = 128;

        private const int MaxWireTextBytes = 0xffff;

        /// <summary>
        /// The 0x7300 add-description request: <c>[u16 len]name</c><c>[u16 len]description</c>. A text over the u16
        /// length prefix gives an empty packet. The widths and order are not confirmed against a server. Text outside
        /// ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildAddDescription(string name, string description, Encoding? encoding = null)
        {
            if (name == null)
            {
                throw new ArgumentNullException(nameof(name));
            }
            if (description == null)
            {
                throw new ArgumentNullException(nameof(description));
            }
            return BuildAddDescription(WireText.Encode(name, encoding, nameof(name)),
                WireText.Encode(description, encoding, nameof(description)));
        }

        /// <summary>The add-description request with both texts as raw bytes.</summary>
        public static Packet BuildAddDescription(ReadOnlySpan<byte> name, ReadOnlySpan<byte> description)
        {
            BodyWriter writer = new BodyWriter();
            if (!TryString(writer, name) || !TryString(writer, description))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpAddDescription, Body = writer.ToArray() };
        }

        /// <summary>The 0x7301 delete-description request: one u32 description id. The width is not confirmed against a server.</summary>
        public static Packet BuildDeleteDescription(uint descriptionId)
        {
            BodyWriter writer = new BodyWriter();
            writer.U32(descriptionId);
            return new Packet { Opcode = OpDeleteDescription, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7304 assign-description request: one group byte, then the u32 description id. The widths and order
        /// are not confirmed against a server.
        /// </summary>
        public static Packet BuildAssignDescription(byte groupId, uint descriptionId)
        {
            BodyWriter writer = new BodyWriter();
            writer.U8(groupId).U32(descriptionId);
            return new Packet { Opcode = OpAssignDescription, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7305 unassign-description request: one group byte, then the u32 description id. The widths and order
        /// are not confirmed against a server.
        /// </summary>
        public static Packet BuildUnassignDescription(byte groupId, uint descriptionId)
        {
            BodyWriter writer = new BodyWriter();
            writer.U8(groupId).U32(descriptionId);
            return new Packet { Opcode = OpUnassignDescription, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7307 edit-description request: the u32 description id, then <c>[u16 len]description</c>. A text over
        /// the u16 length prefix gives an empty packet. The widths and order are not confirmed against a server. Text
        /// outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildEditDescription(uint descriptionId, string description, Encoding? encoding = null)
        {
            if (description == null)
            {
                throw new ArgumentNullException(nameof(description));
            }
            return BuildEditDescription(descriptionId, WireText.Encode(description, encoding, nameof(description)));
        }

        /// <summary>The edit-description request with the description as raw bytes.</summary>
        public static Packet BuildEditDescription(uint descriptionId, ReadOnlySpan<byte> description)
        {
            BodyWriter writer = new BodyWriter();
            writer.U32(descriptionId);
            if (!TryString(writer, description))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpEditDescription, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7400 user query request: <c>[u16 len]query</c>. The text is sent as it is; the server puts it in a
        /// database command, so the caller must refuse a <c>'</c> in text from others before calling this method.
        /// A query over 65535 bytes gives an empty packet. Text outside ASCII needs <paramref name="encoding"/>.
        /// </summary>
        public static Packet BuildQueryUsers(string query, Encoding? encoding = null)
        {
            if (query == null)
            {
                throw new ArgumentNullException(nameof(query));
            }
            return BuildQueryUsers(WireText.Encode(query, encoding, nameof(query)));
        }

        /// <summary>The user query request with the query as raw bytes; the same quoting warning applies to the caller.</summary>
        public static Packet BuildQueryUsers(ReadOnlySpan<byte> query)
        {
            BodyWriter writer = new BodyWriter();
            if (!TryString(writer, query))
            {
                return new Packet();
            }
            return new Packet { Opcode = OpQueryUsers, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7401 add-user request: the 518-byte record verbatim. Any other length gives an empty packet. The
        /// record is raw and carries a password hash that must never be printed or logged. The record layout is not
        /// confirmed against a server.
        /// </summary>
        public static Packet BuildAddUser(byte[] record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (record.Length != UserRecordSize)
            {
                return new Packet();
            }
            return new Packet { Opcode = OpAddUser, Body = (byte[])record.Clone() };
        }

        /// <summary>The 0x7402 delete-user request: one u32 user id. The width is not confirmed against a server.</summary>
        public static Packet BuildDeleteUser(uint userId)
        {
            BodyWriter writer = new BodyWriter();
            writer.U32(userId);
            return new Packet { Opcode = OpDeleteUser, Body = writer.ToArray() };
        }

        /// <summary>
        /// The 0x7403 change-user request: the 518-byte record verbatim, which selects a password change or a group
        /// change inside the record. Any other length gives an empty packet. The record is raw and carries a password
        /// hash that must never be printed or logged. The record layout is not confirmed against a server.
        /// </summary>
        public static Packet BuildChangeUser(byte[] record)
        {
            if (record == null)
            {
                throw new ArgumentNullException(nameof(record));
            }
            if (record.Length != UserRecordSize)
            {
                return new Packet();
            }
            return new Packet { Opcode = OpChangeUser, Body = (byte[])record.Clone() };
        }

        /// <summary>Reads the 0xB300 add-description answer; only the opcode is checked and the body is kept verbatim.</summary>
        public static bool TryParseAddDescriptionResult(Packet packet, [NotNullWhen(true)] out RawResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseRaw(packet, OpAddDescriptionResult, out result, out error);
        }

        /// <summary>Reads the 0xB301 delete-description answer; only the opcode is checked and the body is kept verbatim.</summary>
        public static bool TryParseDeleteDescriptionResult(Packet packet, [NotNullWhen(true)] out RawResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseRaw(packet, OpDeleteDescriptionResult, out result, out error);
        }

        /// <summary>Reads the 0xB304 assign-description answer; only the opcode is checked and the body is kept verbatim.</summary>
        public static bool TryParseAssignDescriptionResult(Packet packet, [NotNullWhen(true)] out RawResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseRaw(packet, OpAssignDescriptionResult, out result, out error);
        }

        /// <summary>Reads the 0xB305 unassign-description answer; only the opcode is checked and the body is kept verbatim.</summary>
        public static bool TryParseUnassignDescriptionResult(Packet packet, [NotNullWhen(true)] out RawResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseRaw(packet, OpUnassignDescriptionResult, out result, out error);
        }

        /// <summary>Reads the 0xB307 edit-description answer; only the opcode is checked and the body is kept verbatim.</summary>
        public static bool TryParseEditDescriptionResult(Packet packet, [NotNullWhen(true)] out RawResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseRaw(packet, OpEditDescriptionResult, out result, out error);
        }

        /// <summary>
        /// Reads the 0x3306 refresh push. Its handler reads nothing, so every body is accepted and only its size is
        /// reported.
        /// </summary>
        public static bool TryParseDescriptionRefreshed(Packet packet, [NotNullWhen(true)] out DescriptionRefreshed? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            if (packet.Opcode != OpDescriptionRefreshed)
            {
                result = null;
                error = "wrong opcode";
                return false;
            }
            result = new DescriptionRefreshed(packet.Body.Length);
            error = null;
            return true;
        }

        /// <summary>
        /// Reads the 0xB400 user page: <c>[u8 result]</c>, <c>[u8 error code]</c> when the result is 2, then one
        /// continuation byte and per record the 518-byte record followed by the next continuation byte, until zero.
        /// The continuation byte is read even after a failure. Trailing bytes after a zero flag are ignored.
        /// </summary>
        public static bool TryParseUserList(Packet packet, [NotNullWhen(true)] out UserListResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpUserList)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated: missing the result byte";
                return false;
            }
            byte errorCode = 0;
            if (status == ResultFailure && !reader.TryU8(out errorCode))
            {
                error = "truncated: missing the error-code byte";
                return false;
            }
            if (!reader.TryU8(out byte more))
            {
                error = "truncated: missing the list continuation byte";
                return false;
            }
            List<UserRecord> records = new List<UserRecord>();
            while (more != 0)
            {
                if (!reader.TryBytes(UserRecordSize, out byte[] raw))
                {
                    error = "truncated: incomplete 0x206-byte user record";
                    return false;
                }
                records.Add(new UserRecord(raw));
                if (!reader.TryU8(out more))
                {
                    error = "truncated: missing the record continuation byte";
                    return false;
                }
            }
            result = new UserListResult(status, errorCode, records);
            error = null;
            return true;
        }

        /// <summary>Reads the 0xB401 add-user answer: <c>[u8 result]</c>, then an error code when it is 2.</summary>
        public static bool TryParseAddUserResult(Packet packet, [NotNullWhen(true)] out AccountResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseAccount(packet, OpAddUserResult, out result, out error);
        }

        /// <summary>Reads the 0xB402 delete-user answer: <c>[u8 result]</c>, then an error code when it is 2.</summary>
        public static bool TryParseDeleteUserResult(Packet packet, [NotNullWhen(true)] out AccountResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseAccount(packet, OpDeleteUserResult, out result, out error);
        }

        /// <summary>Reads the 0xB403 change-user answer: <c>[u8 result]</c>, then an error code when it is 2.</summary>
        public static bool TryParseChangeUserResult(Packet packet, [NotNullWhen(true)] out AccountResult? result,
            [NotNullWhen(false)] out string? error)
        {
            return TryParseAccount(packet, OpChangeUserResult, out result, out error);
        }

        private static bool TryParseRaw(Packet packet, ushort opcode, [NotNullWhen(true)] out RawResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            if (packet.Opcode != opcode)
            {
                result = null;
                error = "wrong opcode";
                return false;
            }
            result = new RawResult(packet.Body);
            error = null;
            return true;
        }

        private static bool TryParseAccount(Packet packet, ushort opcode, [NotNullWhen(true)] out AccountResult? result,
            [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != opcode)
            {
                error = "wrong opcode";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated: missing the result byte";
                return false;
            }
            byte errorCode = 0;
            if (status == ResultFailure && !reader.TryU8(out errorCode))
            {
                error = "truncated: missing the error-code byte";
                return false;
            }
            result = new AccountResult(status, errorCode);
            error = null;
            return true;
        }

        private static bool TryString(BodyWriter writer, ReadOnlySpan<byte> value)
        {
            if (value.Length > MaxWireTextBytes)
            {
                return false;
            }
            writer.String(value);
            return true;
        }
    }
}

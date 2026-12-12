using System;

namespace Silkroad.Smc.Plugins.Security
{
    /// <summary>
    /// The 518-byte console-user record, shared by the 0x7401 and 0x7403 requests and the 0xB400 answer. The raw
    /// bytes are kept verbatim; the accessors read the fields at the offsets the console uses.
    /// <para>
    /// The record carries a password hash. It is never printed, logged or put in an exception here, and callers must
    /// not do so either. The record also contains fields whose meaning is not confirmed against a server, so
    /// <see cref="Raw"/> is the authoritative value.
    /// </para>
    /// </summary>
    public sealed class UserRecord
    {
        /// <summary>
        /// Wraps a raw record. The array must be exactly 518 bytes; it is kept as it is and not copied, so the caller
        /// must not change it afterwards. The record carries a password hash that must never be printed or logged.
        /// </summary>
        /// <param name="raw">The whole 518-byte record.</param>
        public UserRecord(byte[] raw)
        {
            if (raw == null)
            {
                throw new ArgumentNullException(nameof(raw));
            }
            if (raw.Length != SecurityCodec.UserRecordSize)
            {
                throw new ArgumentException("A user record is exactly 518 bytes.", nameof(raw));
            }
            Raw = raw;
        }

        /// <summary>The whole 518-byte record, raw.</summary>
        public byte[] Raw { get; }

        /// <summary>The account id at offset 0, a u32.</summary>
        public uint Id => (uint)(Raw[0] | (Raw[1] << 8) | (Raw[2] << 16) | (Raw[3] << 24));

        /// <summary>The user id at offset 4, a 128-byte character buffer cut at the first NUL.</summary>
        public byte[] UserId => Text(4, 128);

        /// <summary>
        /// The password hash at offset 0x84, a 32-byte buffer cut at the first NUL. This value must never be printed,
        /// logged or put in an exception.
        /// </summary>
        public byte[] PasswordHash => Text(0x84, 32);

        /// <summary>The display name at offset 0xA4, a 16-byte character buffer cut at the first NUL.</summary>
        public byte[] Name => Text(0xa4, 16);

        /// <summary>The first security string at offset 0xB4, a 32-byte buffer cut at the first NUL.</summary>
        public byte[] SecurityString1 => Text(0xb4, 32);

        /// <summary>The second security string at offset 0xD4, a 32-byte buffer cut at the first NUL.</summary>
        public byte[] SecurityString2 => Text(0xd4, 32);

        /// <summary>The organisation at offset 0xF4, a 128-byte character buffer cut at the first NUL.</summary>
        public byte[] Organization => Text(0xf4, 128);

        /// <summary>The role at offset 0x174, a 128-byte character buffer cut at the first NUL.</summary>
        public byte[] Role => Text(0x174, 128);

        /// <summary>The primary security level at offset 0x1F4.</summary>
        public byte PrimarySecurity => Raw[0x1f4];

        /// <summary>The content security level at offset 0x1F5.</summary>
        public byte ContentSecurity => Raw[0x1f5];

        /// <summary>The address at offset 0x1F6, a 16-byte character buffer cut at the first NUL.</summary>
        public byte[] Ip => Text(0x1f6, 16);

        /// <summary>
        /// The raw bytes of the character buffer at <paramref name="offset"/>, cut at the first NUL and never longer
        /// than <paramref name="width"/> or the end of the record.
        /// </summary>
        public byte[] Text(int offset, int width)
        {
            if (offset < 0 || offset >= Raw.Length)
            {
                return Array.Empty<byte>();
            }
            if (width < 0)
            {
                width = 0;
            }
            if (width > Raw.Length - offset)
            {
                width = Raw.Length - offset;
            }
            int length = 0;
            while (length < width && Raw[offset + length] != 0)
            {
                length++;
            }
            byte[] value = new byte[length];
            Array.Copy(Raw, offset, value, 0, length);
            return value;
        }
    }
}

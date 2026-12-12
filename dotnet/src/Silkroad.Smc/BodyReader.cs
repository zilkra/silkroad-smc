using System;

namespace Silkroad.Smc
{
    /// <summary>
    /// A strict little-endian reader over a message body: every read checks that the bytes are still inside the
    /// body, and the first failure keeps its reason in <see cref="Error"/>. Plugin codecs read with it.
    /// </summary>
    internal sealed class BodyReader
    {
        private readonly byte[] _body;
        private int _position;

        /// <summary>Starts at the first byte of <paramref name="body"/>.</summary>
        public BodyReader(byte[] body)
        {
            _body = body ?? throw new ArgumentNullException(nameof(body));
        }

        /// <summary>Bytes not read yet.</summary>
        public int Remaining => _body.Length - _position;

        /// <summary>The reason of the first failed read, or null.</summary>
        public string? Error { get; private set; }

        /// <summary>Reads one byte.</summary>
        public bool TryU8(out byte value)
        {
            value = 0;
            if (Remaining < 1)
            {
                return Fail("truncated body");
            }
            value = _body[_position++];
            return true;
        }

        /// <summary>Reads a little-endian u16.</summary>
        public bool TryU16(out ushort value)
        {
            value = 0;
            if (Remaining < 2)
            {
                return Fail("truncated body");
            }
            value = (ushort)(_body[_position] | (_body[_position + 1] << 8));
            _position += 2;
            return true;
        }

        /// <summary>Reads a little-endian u32.</summary>
        public bool TryU32(out uint value)
        {
            value = 0;
            if (Remaining < 4)
            {
                return Fail("truncated body");
            }
            value = (uint)(_body[_position] | (_body[_position + 1] << 8) | (_body[_position + 2] << 16) | (_body[_position + 3] << 24));
            _position += 4;
            return true;
        }

        /// <summary>Reads exactly <paramref name="count"/> raw bytes.</summary>
        public bool TryBytes(int count, out byte[] value)
        {
            value = new byte[0];
            if (count < 0 || Remaining < count)
            {
                return Fail("truncated body");
            }
            value = new byte[count];
            Array.Copy(_body, _position, value, 0, count);
            _position += count;
            return true;
        }

        /// <summary>Reads the framework's string form: a u16 length and that many bytes.</summary>
        public bool TryString(out byte[] value)
        {
            value = new byte[0];
            if (!TryU16(out ushort length))
            {
                return Fail("truncated: missing a string length");
            }
            if (Remaining < length)
            {
                return Fail("truncated: string length past the end of the body");
            }
            return TryBytes(length, out value);
        }

        /// <summary>Records <paramref name="reason"/> unless an earlier failure already did. Always returns false.</summary>
        public bool Fail(string reason)
        {
            if (Error == null)
            {
                Error = reason;
            }
            return false;
        }
    }
}

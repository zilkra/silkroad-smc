using System;
using System.IO;

namespace Silkroad.Smc
{
    /// <summary>A little-endian message body builder. Plugin codecs write requests with it.</summary>
    internal sealed class BodyWriter
    {
        private readonly MemoryStream _stream = new MemoryStream();

        /// <summary>Appends one byte.</summary>
        public BodyWriter U8(byte value)
        {
            _stream.WriteByte(value);
            return this;
        }

        /// <summary>Appends a little-endian u16.</summary>
        public BodyWriter U16(ushort value)
        {
            _stream.WriteByte((byte)value);
            _stream.WriteByte((byte)(value >> 8));
            return this;
        }

        /// <summary>Appends a little-endian u32.</summary>
        public BodyWriter U32(uint value)
        {
            U16((ushort)value);
            return U16((ushort)(value >> 16));
        }

        /// <summary>Appends raw bytes.</summary>
        public BodyWriter Bytes(ReadOnlySpan<byte> value)
        {
            _stream.Write(value);
            return this;
        }

        /// <summary>Appends the framework's string form: a u16 length and the bytes.</summary>
        public BodyWriter String(ReadOnlySpan<byte> value)
        {
            U16((ushort)value.Length);
            return Bytes(value);
        }

        /// <summary>The body built so far.</summary>
        public byte[] ToArray() => _stream.ToArray();
    }
}

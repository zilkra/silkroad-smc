namespace Silkroad.Smc.Plugins.SrUserEdit
{
    /// <summary>What an <see cref="EditPart"/> writes into a 0x4007 edit body.</summary>
    public enum EditPartKind
    {
        /// <summary>One raw byte.</summary>
        Byte,

        /// <summary>A string as <c>[u16 len]bytes</c>.</summary>
        Text,

        /// <summary>A number of 1, 2, 4 or 8 bytes, little-endian.</summary>
        Number
    }

    /// <summary>
    /// One field of a 0x4007 edit body, in wire order. The builder writes the parts as they are, so a part's
    /// kind and width decide the bytes. The values that the retail editor puts in the selector bytes and in the
    /// widths of most tail fields are not confirmed against a server; the caller supplies them.
    /// </summary>
    public sealed class EditPart
    {
        internal EditPart(EditPartKind kind, byte byteValue, byte[] text, byte width, ulong number)
        {
            Kind = kind;
            Byte = byteValue;
            Text = text;
            Width = width;
            Number = number;
        }

        /// <summary>Which of the three fields this part carries.</summary>
        public EditPartKind Kind { get; }

        /// <summary>The value of a <see cref="EditPartKind.Byte"/> part.</summary>
        public byte Byte { get; }

        /// <summary>The bytes of a <see cref="EditPartKind.Text"/> part, without the length prefix.</summary>
        public byte[] Text { get; }

        /// <summary>The width in bytes of a <see cref="EditPartKind.Number"/> part: 1, 2, 4 or 8.</summary>
        public byte Width { get; }

        /// <summary>The value of a <see cref="EditPartKind.Number"/> part.</summary>
        public ulong Number { get; }
    }
}

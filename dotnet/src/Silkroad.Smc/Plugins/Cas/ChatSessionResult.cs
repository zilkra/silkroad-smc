using System;

namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>The decoded 0xB416 chat session answer.</summary>
    public sealed class ChatSessionResult
    {
        internal ChatSessionResult(byte operation, byte result, bool hasTail, uint id1, uint id2, bool hasText, byte[] text)
        {
            Operation = operation;
            Result = result;
            HasTail = hasTail;
            Id1 = id1;
            Id2 = id2;
            HasText = hasText;
            Text = text;
        }

        /// <summary>The operation byte: 0 invite, 1 close, 2 chat line.</summary>
        public byte Operation { get; }

        /// <summary>The result byte; 2 is the failure.</summary>
        public byte Result { get; }

        /// <summary>True when a tail was read (also operation 0 with result 2: its single u32).</summary>
        public bool HasTail { get; }

        /// <summary>The first u32 of the tail; read by operations 0, 1 and 2.</summary>
        public uint Id1 { get; }

        /// <summary>The second u32 of the tail; read by operation 0 only.</summary>
        public uint Id2 { get; }

        /// <summary>True when the chat line was read.</summary>
        public bool HasText { get; }

        /// <summary>The chat line for operation 2, raw bytes; empty otherwise.</summary>
        public byte[] Text { get; }
    }
}

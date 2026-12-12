using System;

namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>
    /// One chat session operation of the customer assistance service: op 0 invites, 1 closes and 2 sends a chat line.
    /// The builder serializes it as the inner 0x7416 message.
    /// </summary>
    public sealed class ChatSessionOp
    {
        /// <summary>The operation byte.</summary>
        public byte Op { get; set; }

        /// <summary>The u32 argument (a GM-call id or record key); its width is not confirmed against a server.</summary>
        public uint Arg { get; set; }

        /// <summary>The chat line, raw bytes; sent only for op 2.</summary>
        public byte[] Text { get; set; } = Array.Empty<byte>();
    }
}

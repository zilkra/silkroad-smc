using System;

namespace Silkroad.Smc.Plugins.Cas
{
    /// <summary>The decoded 0x3415 item event push.</summary>
    public sealed class ItemEvent
    {
        internal ItemEvent(byte eventId, uint gmcallId, bool hasText, byte[] text)
        {
            Event = eventId;
            GmcallId = gmcallId;
            HasText = hasText;
            Text = text;
        }

        /// <summary>The event byte: 0 accepted, 1 denied, 2 closed by the user, 3 opens the chat window.</summary>
        public byte Event { get; }

        /// <summary>The GM-call id.</summary>
        public uint GmcallId { get; }

        /// <summary>True when the chat text was read (event 3 only).</summary>
        public bool HasText { get; }

        /// <summary>The chat text, raw bytes; empty unless <see cref="HasText"/>.</summary>
        public byte[] Text { get; }
    }
}

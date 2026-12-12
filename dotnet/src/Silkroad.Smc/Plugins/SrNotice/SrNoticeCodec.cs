using System;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.SrNotice
{
    /// <summary>
    /// The SR_Notice plugin of the console: one relayed send-notice request per shard and one answer per shard, as a
    /// pure codec. The shared vectors in <c>vectors/&lt;game build&gt;/sr_notice.txt</c> pin every message.
    /// </summary>
    public static class SrNoticeCodec
    {
        /// <summary>The relayed inner opcode of the send-notice request.</summary>
        public const ushort OpInnerSendNotice = 0x4004;

        /// <summary>The send-notice answer for one shard.</summary>
        public const ushort OpSendNoticeResult = 0x8004;

        /// <summary>The retail notice limit the console enforces, in bytes. The codec itself does not refuse a longer text.</summary>
        public const int MaxNoticeBytes = 200;

        /// <summary>
        /// The 0x4004 send-notice request: the notice text as <c>[u16 len][text]</c>. Players
        /// see the text decoded with the code page of their own Windows, so text outside ASCII needs <paramref name="encoding"/>
        /// (for example code page 1254 for Turkish players); without it an <see cref="ArgumentException"/> is thrown.
        /// The caller wraps the packet in the shard relay envelope; the notice limit belongs to the console, not to
        /// the codec, so it is not enforced here.
        /// CAPTURE_GATED: whether the export sends the text raw or after a transformation is unproven; raw text is the
        /// best-supported reading.
        /// </summary>
        public static Packet BuildSendNotice(string text, Encoding? encoding = null)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            return BuildSendNotice(WireText.Encode(text, encoding, nameof(text)));
        }

        /// <summary>The send-notice request with the text as raw bytes.</summary>
        public static Packet BuildSendNotice(ReadOnlySpan<byte> text) =>
            new Packet { Opcode = OpInnerSendNotice, Body = new BodyWriter().String(text).ToArray() };

        /// <summary>
        /// Reads the 0x8004 send-notice answer: <c>[u8 result][u16 shard id]</c> and, when the result is 1,
        /// <c>[u16 len][text]</c>. A length longer than the rest of the body is clamped to what is there, as the
        /// console's reader does, and trailing bytes are ignored.
        /// </summary>
        public static bool TryParseSendNoticeResult(Packet packet, [NotNullWhen(true)] out SendNoticeResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpSendNoticeResult)
            {
                error = "not a 0x8004 send-notice answer";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte value))
            {
                error = "truncated result byte";
                return false;
            }
            if (!reader.TryU16(out ushort shardId))
            {
                error = "truncated shard body id";
                return false;
            }
            byte[] text = new byte[0];
            if (value == 1)
            {
                if (!reader.TryU16(out ushort length))
                {
                    error = "truncated notice text length";
                    return false;
                }
                int take = Math.Min((int)length, reader.Remaining);
                reader.TryBytes(take, out text);
            }
            result = new SendNoticeResult(value, shardId, text);
            error = null;
            return true;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using Silkroad.Net;

namespace Silkroad.Smc.Plugins.Notice
{
    /// <summary>
    /// The Notice plugin of the console: the launcher-notice article editor (three writes and one list), as a pure
    /// codec. The shared vectors in <c>vectors/&lt;game build&gt;/notice.txt</c> pin every message. Every request goes
    /// straight to the GlobalManager.
    /// </summary>
    public static class NoticeCodec
    {
        /// <summary>The notice list request.</summary>
        public const ushort OpListNotices = 0x7206;

        /// <summary>The add-article request.</summary>
        public const ushort OpAddNotice = 0x7207;

        /// <summary>The delete-article request.</summary>
        public const ushort OpDeleteNotice = 0x7208;

        /// <summary>The edit-article request.</summary>
        public const ushort OpEditNotice = 0x7209;

        /// <summary>The notice article list answer.</summary>
        public const ushort OpNoticeList = 0xb206;

        /// <summary>The add-article answer.</summary>
        public const ushort OpAddResult = 0xb207;

        /// <summary>
        /// The delete-article answer. CAPTURE_GATED: request 0x7208 delete and 0x7209 edit, so by the 7xxx to bxxx
        /// rule the answers are 0xb208 and 0xb209; the handlers are bare labels. Both write parsers accept either.
        /// </summary>
        public const ushort OpDeleteAnswer = 0xb208;

        /// <summary>The edit-article answer; see <see cref="OpDeleteAnswer"/> for the CAPTURE_GATED note.</summary>
        public const ushort OpEditAnswer = 0xb209;

        /// <summary>The add-article request: <c>[u8 content id][u16 len]subject[u16 len]text</c>. The content id is one byte.</summary>
        public static Packet BuildAddNotice(byte contentId, string subject, string text, Encoding? encoding = null)
        {
            if (subject == null)
            {
                throw new ArgumentNullException(nameof(subject));
            }
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            return BuildAddNotice(contentId, WireText.Encode(subject, encoding, nameof(subject)), WireText.Encode(text, encoding, nameof(text)));
        }

        /// <summary>The add-article request with the subject and text as raw bytes.</summary>
        public static Packet BuildAddNotice(byte contentId, ReadOnlySpan<byte> subject, ReadOnlySpan<byte> text) =>
            new Packet
            {
                Opcode = OpAddNotice,
                Body = new BodyWriter().U8(contentId).String(subject).String(text).ToArray()
            };

        /// <summary>The edit-article request: <c>[u32 id][u16 len]subject[u16 len]text</c>.</summary>
        public static Packet BuildEditNotice(uint id, string subject, string text, Encoding? encoding = null)
        {
            if (subject == null)
            {
                throw new ArgumentNullException(nameof(subject));
            }
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            return BuildEditNotice(id, WireText.Encode(subject, encoding, nameof(subject)), WireText.Encode(text, encoding, nameof(text)));
        }

        /// <summary>The edit-article request with the subject and text as raw bytes.</summary>
        public static Packet BuildEditNotice(uint id, ReadOnlySpan<byte> subject, ReadOnlySpan<byte> text) =>
            new Packet { Opcode = OpEditNotice, Body = new BodyWriter().U32(id).String(subject).String(text).ToArray() };

        /// <summary>The delete-article request: <c>[u32 id]</c>.</summary>
        public static Packet BuildDeleteNotice(uint id) =>
            new Packet { Opcode = OpDeleteNotice, Body = new BodyWriter().U32(id).ToArray() };

        /// <summary>
        /// The notice list request: <c>[u8 content id]</c>. An empty body made the retail GlobalManager close the
        /// session, so the byte is always written.
        /// </summary>
        public static Packet BuildListNotices(byte contentId = 0) =>
            new Packet { Opcode = OpListNotices, Body = new BodyWriter().U8(contentId).ToArray() };

        /// <summary>
        /// Reads the 0xB206 notice list: <c>[u8 result]</c> and, for a result other than 2, <c>[u8 more]</c> and per
        /// row <c>[u32 id][u8 flag][u16 len]subject[u16 len]text[16 byte EditDate][u8 more]</c>. Result 2 carries no
        /// rows. Bytes after the final zero flag are ignored.
        /// </summary>
        public static bool TryParseNoticeList(Packet packet, [NotNullWhen(true)] out NoticeListResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != OpNoticeList)
            {
                error = "not a 0xb206 notice-list answer";
                return false;
            }
            BodyReader reader = new BodyReader(packet.Body);
            if (!reader.TryU8(out byte status))
            {
                error = "truncated result byte";
                return false;
            }
            if (status == 2)
            {
                result = new NoticeListResult(status, new List<NoticeArticle>());
                error = null;
                return true;
            }
            if (!reader.TryU8(out byte more))
            {
                error = "truncated row flag";
                return false;
            }
            List<NoticeArticle> articles = new List<NoticeArticle>();
            while (more != 0)
            {
                if (!reader.TryU32(out uint id) || !reader.TryU8(out byte flag) ||
                    !reader.TryString(out byte[] subject) || !reader.TryString(out byte[] text) ||
                    !reader.TryBytes(16, out byte[] editDate))
                {
                    error = reader.Error ?? "truncated article";
                    return false;
                }
                articles.Add(new NoticeArticle(id, flag, subject, text, editDate));
                if (!reader.TryU8(out more))
                {
                    error = "truncated row flag";
                    return false;
                }
            }
            result = new NoticeListResult(status, articles);
            error = null;
            return true;
        }

        /// <summary>Reads the 0xB207 add-article answer. See <see cref="NoticeWriteResult"/>.</summary>
        public static bool TryParseAddNoticeResult(Packet packet, [NotNullWhen(true)] out NoticeWriteResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseWriteResult(packet, OpAddResult, OpAddResult, out result, out error);

        /// <summary>Reads the edit-article answer; either 0xB208 or 0xB209 is accepted.</summary>
        public static bool TryParseEditNoticeResult(Packet packet, [NotNullWhen(true)] out NoticeWriteResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseWriteResult(packet, OpEditAnswer, OpDeleteAnswer, out result, out error);

        /// <summary>Reads the delete-article answer; either 0xB208 or 0xB209 is accepted.</summary>
        public static bool TryParseDeleteNoticeResult(Packet packet, [NotNullWhen(true)] out NoticeWriteResult? result, [NotNullWhen(false)] out string? error) =>
            TryParseWriteResult(packet, OpDeleteAnswer, OpEditAnswer, out result, out error);

        private static bool TryParseWriteResult(Packet packet, ushort opcodeA, ushort opcodeB, [NotNullWhen(true)] out NoticeWriteResult? result, [NotNullWhen(false)] out string? error)
        {
            if (packet == null)
            {
                throw new ArgumentNullException(nameof(packet));
            }
            result = null;
            if (packet.Opcode != opcodeA && packet.Opcode != opcodeB)
            {
                error = "not a 0x" + opcodeA.ToString("x4", System.Globalization.CultureInfo.InvariantCulture) + " write answer";
                return false;
            }
            result = packet.Body.Length == 0
                ? new NoticeWriteResult(false, 0)
                : new NoticeWriteResult(true, packet.Body[0]);
            error = null;
            return true;
        }
    }
}

using System;
using System.Text;

namespace Silkroad.Smc
{
    /// <summary>Turns the text arguments of the request builders into the bytes of the message.</summary>
    internal static class WireText
    {
        /// <summary>
        /// The bytes of <paramref name="text"/>. The protocol does not say which code page a text uses, and the game client reads
        /// it with the code page of the player's Windows. So text outside ASCII needs an explicit encoding, and a character the
        /// encoding does not have is an error instead of a question mark.
        /// </summary>
        public static byte[] Encode(string text, Encoding? encoding, string parameter)
        {
            if (encoding == null)
            {
                foreach (char c in text)
                {
                    if (c > 0x7f)
                    {
                        throw new ArgumentException("The text has characters outside ASCII. Pass the encoding the players use " +
                            "(for example code page 1254 or 1256), or pass the encoded bytes.", parameter);
                    }
                }
                return Encoding.ASCII.GetBytes(text);
            }
            Encoding strict = (Encoding)encoding.Clone();
            strict.EncoderFallback = EncoderFallback.ExceptionFallback;
            return strict.GetBytes(text);
        }
    }
}

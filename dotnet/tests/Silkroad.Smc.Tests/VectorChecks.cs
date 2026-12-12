using System;
using System.Collections.Generic;
using System.Globalization;
using Silkroad.Net;
using Xunit;

namespace Silkroad.Smc.Tests
{
    /// <summary>The checks every vector theory shares.</summary>
    internal static class VectorChecks
    {
        /// <summary>The packet an s2c case describes: its opcode and body.</summary>
        public static Packet PacketOf(VectorCase c) => new Packet { Opcode = (ushort)c.Num("opcode_u16"), Body = c.Bytes("body") };

        /// <summary>c2s: the built message equals the case, or, for result = refused, there is nothing to send.</summary>
        public static void AssertBuilt(VectorCase c, Packet built)
        {
            string result = c.Has("result") ? c.Raw("result") : "ok";
            if (result == "refused")
            {
                Assert.Equal(0, built.Opcode);
                Assert.Empty(built.Body);
                return;
            }
            Assert.Equal((ushort)c.Num("opcode_u16"), built.Opcode);
            Assert.Equal(c.Bytes("body"), built.Body);
        }

        /// <summary>s2c: the decoder agrees with result = ok | refused. True when the fields are to be compared.</summary>
        public static bool AssertDecoded(VectorCase c, bool decoded)
        {
            Assert.Equal(c.Raw("result"), decoded ? "ok" : "refused");
            return decoded;
        }

        public static string Hex4(int value) => (value & 0xffff).ToString("x4", CultureInfo.InvariantCulture);

        public static string Join(IEnumerable<string> items)
        {
            string joined = string.Join(",", items);
            return joined.Length == 0 ? "-" : joined;
        }
    }
}

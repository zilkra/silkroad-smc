using System;

namespace Silkroad.Smc
{
    /// <summary>The GlobalManager could not hand a relayed request to its module: no module with that body id is connected.</summary>
    public sealed class ShardRelayException : Exception
    {
        /// <summary>Creates the exception for one failed relay.</summary>
        public ShardRelayException(ushort shardBodyId, ushort innerOpcode)
            : base("The GlobalManager could not relay the message 0x" + innerOpcode.ToString("x4", System.Globalization.CultureInfo.InvariantCulture) +
                " to the server body " + shardBodyId.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".")
        {
            ShardBodyId = shardBodyId;
            InnerOpcode = innerOpcode;
        }

        /// <summary>The ServerBody id the request was for.</summary>
        public ushort ShardBodyId { get; }

        /// <summary>The opcode of the request inside the relay.</summary>
        public ushort InnerOpcode { get; }
    }
}

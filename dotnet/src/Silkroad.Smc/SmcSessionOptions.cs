using System;
using System.Text;

namespace Silkroad.Smc
{
    /// <summary>Settings of an <see cref="SmcSession"/>. A new instance holds the values the retail console uses.</summary>
    public sealed class SmcSessionOptions
    {
        /// <summary>The game build of the server. The session keeps the value it was created with. Default vSRO 1.188.</summary>
        public SmcTarget Target { get; set; } = SmcTarget.Vsro;

        /// <summary>Run the security handshake (0x5000 / 0x9000) first. False is for a bare frame stream, for tests.</summary>
        public bool SecurityHandshake { get; set; } = true;

        /// <summary>
        /// Send a keep-alive (0x2002) after this much send-idle time, once the login has been sent. Zero or less turns
        /// the keep-alive off. The default is 5 seconds.
        /// </summary>
        public TimeSpan KeepAliveIdle { get; set; } = TimeSpan.FromMilliseconds(5000);

        /// <summary>
        /// The encoding of the user name and the password. Null (the default) accepts ASCII only. The login sends a hash of the
        /// password bytes, so it must be the code page the account was created with.
        /// </summary>
        public Encoding? CredentialEncoding { get; set; }

        /// <summary>Send the architecture request (0x7002) right after a successful login, as the retail console does.</summary>
        public bool RequestArchitecture { get; set; } = true;

        /// <summary>How long <see cref="SmcSession.LoginAsync"/> waits for the whole login, handshake included. Default 10 seconds.</summary>
        public TimeSpan LoginTimeout { get; set; } = TimeSpan.FromSeconds(10);

        /// <summary>How long a request waits for its answer. Default 10 seconds.</summary>
        public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(10);

        /// <summary>How long a frame may take to arrive once its first byte has: a stalled peer is dropped after this. Default 10 seconds.</summary>
        public TimeSpan FrameTimeout { get; set; } = TimeSpan.FromSeconds(10);
    }
}

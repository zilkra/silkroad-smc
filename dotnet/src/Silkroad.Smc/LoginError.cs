namespace Silkroad.Smc
{
    /// <summary>How a console login ended.</summary>
    public enum LoginError
    {
        /// <summary>The GlobalManager accepted the login.</summary>
        None,

        /// <summary>The account or password was refused (retail text: "invalid user info").</summary>
        BadCredentials,

        /// <summary>The GlobalManager could not reach its database.</summary>
        DbError,

        /// <summary>The GlobalManager refused the console version.</summary>
        Version,

        /// <summary>No answer arrived in time.</summary>
        Timeout,

        /// <summary>The connection failed, or the peer is not a GlobalManager.</summary>
        Transport,

        /// <summary>The account is known but may not use the console (it lacks the console login permission).</summary>
        AccessDenied,

        /// <summary><see cref="SmcSessionOptions.Target"/> names a game build the library cannot talk to yet. Nothing was sent.</summary>
        UnsupportedTarget
    }
}

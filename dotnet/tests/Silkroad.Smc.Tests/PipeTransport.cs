using System;
using System.Collections.Generic;
using System.Threading;
using Silkroad.Net;

namespace Silkroad.Smc.Tests
{
    /// <summary>One end of an in-memory byte pipe. <see cref="CreatePair"/> gives the console end and the server end.</summary>
    internal sealed class PipeTransport : IByteTransport
    {
        private readonly object _gate = new object();
        private readonly Queue<byte> _incoming = new Queue<byte>();
        private PipeTransport? _peer;
        private bool _closed;
        private bool _remoteClosed;

        public static (PipeTransport Client, PipeTransport Server) CreatePair()
        {
            PipeTransport a = new PipeTransport();
            PipeTransport b = new PipeTransport();
            a._peer = b;
            b._peer = a;
            return (a, b);
        }

        public bool SendAll(ReadOnlySpan<byte> data)
        {
            PipeTransport peer = _peer!;
            lock (_gate)
            {
                if (_closed)
                {
                    return false;
                }
            }
            lock (peer._gate)
            {
                if (peer._closed)
                {
                    return false;
                }
                foreach (byte b in data)
                {
                    peer._incoming.Enqueue(b);
                }
                Monitor.PulseAll(peer._gate);
            }
            return true;
        }

        public bool RecvAll(Span<byte> data)
        {
            lock (_gate)
            {
                for (int i = 0; i < data.Length; i++)
                {
                    while (_incoming.Count == 0)
                    {
                        if (_closed || _remoteClosed)
                        {
                            return false;
                        }
                        Monitor.Wait(_gate);
                    }
                    data[i] = _incoming.Dequeue();
                }
            }
            return true;
        }

        public bool WaitReadable(int timeoutMs)
        {
            lock (_gate)
            {
                if (_incoming.Count > 0 || _closed || _remoteClosed)
                {
                    return true;
                }
                if (timeoutMs <= 0)
                {
                    return false;
                }
                Monitor.Wait(_gate, timeoutMs);
                return _incoming.Count > 0 || _closed || _remoteClosed;
            }
        }

        /// <summary>Bytes waiting to be read on this end.</summary>
        public int Available
        {
            get
            {
                lock (_gate)
                {
                    return _incoming.Count;
                }
            }
        }

        /// <summary>Closes this end. The other end reads what is left, then sees the pipe closed.</summary>
        public void Close()
        {
            lock (_gate)
            {
                _closed = true;
                Monitor.PulseAll(_gate);
            }
            PipeTransport peer = _peer!;
            lock (peer._gate)
            {
                peer._remoteClosed = true;
                Monitor.PulseAll(peer._gate);
            }
        }

        public void Dispose() => Close();
    }
}

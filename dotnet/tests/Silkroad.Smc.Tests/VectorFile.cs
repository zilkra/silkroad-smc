using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

namespace Silkroad.Smc.Tests
{
    /// <summary>One case of a vectors/&lt;game build&gt;/*.txt file (format: vectors/README.md).</summary>
    public sealed class VectorCase
    {
        private readonly Dictionary<string, string> _fields = new Dictionary<string, string>();

        public VectorCase(string file, string name)
        {
            File = file;
            Name = name;
        }

        public string File { get; }
        public string Name { get; }

        internal void Set(string key, string value)
        {
            _fields[key] = value;
        }

        public bool Has(string key) => _fields.ContainsKey(key);

        /// <summary>The raw value of a field.</summary>
        public string Raw(string key)
        {
            if (!_fields.TryGetValue(key, out string? value))
            {
                throw new InvalidDataException(File + " case " + Name + ": missing field '" + key + "'");
            }
            return value;
        }

        /// <summary>Plain text: '-' is empty, repeat:&lt;char&gt;:&lt;count&gt; is count copies of the character.</summary>
        public string Str(string key)
        {
            string v = Raw(key);
            if (v == "-")
            {
                return "";
            }
            if (v.StartsWith("repeat:", StringComparison.Ordinal) && v.Length >= 10 && v[8] == ':')
            {
                return new string(v[7], int.Parse(v.Substring(9), CultureInfo.InvariantCulture));
            }
            return v;
        }

        /// <summary>Lower case hex without spaces; '-' is the empty byte string.</summary>
        public byte[] Bytes(string key)
        {
            string v = Raw(key);
            if (v == "-")
            {
                return new byte[0];
            }
            if (v.Length % 2 != 0)
            {
                throw new InvalidDataException(File + " case " + Name + ": '" + key + "' has an odd number of hex digits");
            }
            byte[] result = new byte[v.Length / 2];
            for (int i = 0; i < result.Length; i++)
            {
                result[i] = (byte)((Nibble(v[2 * i]) << 4) | Nibble(v[2 * i + 1]));
            }
            return result;
        }

        /// <summary>Fields ending in _u8, _u16 or _u32: hex digits, most significant first, 2, 4 or 8 of them.</summary>
        public uint Num(string key)
        {
            string v = Raw(key);
            int width = key.EndsWith("_u8", StringComparison.Ordinal) ? 2 : key.EndsWith("_u16", StringComparison.Ordinal) ? 4 : 8;
            if (v.Length != width)
            {
                throw new InvalidDataException(File + " case " + Name + ": '" + key + "' must have " + width + " hex digits");
            }
            return uint.Parse(v, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
        }

        /// <summary>A decimal count.</summary>
        public int Dec(string key) => int.Parse(Raw(key), NumberStyles.None, CultureInfo.InvariantCulture);

        public bool Flag(string key)
        {
            string v = Raw(key);
            if (v != "0" && v != "1")
            {
                throw new InvalidDataException(File + " case " + Name + ": '" + key + "' is not 0 or 1");
            }
            return v == "1";
        }

        public override string ToString() => Name;

        private int Nibble(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            throw new InvalidDataException(File + " case " + Name + ": bad hex digit '" + c + "' (lower case only)");
        }
    }

    public static class VectorFile
    {
        /// <summary>The game build whose vectors these tests run.</summary>
        public const string Build = "vsro-1.188";

        public static string Directory => Path.Combine(AppContext.BaseDirectory, "vectors", Build);

        /// <summary>
        /// Reads every case of a file. A malformed file throws; so does a file that holds no cases, a missing
        /// "# build:" line, or a duplicate case name.
        /// </summary>
        public static List<VectorCase> Load(string file)
        {
            string path = Path.Combine(Directory, file);
            List<VectorCase> cases = new List<VectorCase>();
            HashSet<string> names = new HashSet<string>();
            VectorCase? current = null;
            bool buildSeen = false;

            foreach (string raw in System.IO.File.ReadAllLines(path))
            {
                string line = raw.Trim();
                if (line.Length == 0)
                {
                    continue;
                }
                if (line[0] == '#')
                {
                    if (line == "# build: " + Build)
                    {
                        buildSeen = true;
                    }
                    continue;
                }
                if (line.StartsWith("case ", StringComparison.Ordinal))
                {
                    if (current != null)
                    {
                        throw new InvalidDataException(file + ": case '" + current.Name + "' has no end");
                    }
                    string name = line.Substring(5).Trim();
                    if (!names.Add(name))
                    {
                        throw new InvalidDataException(file + ": duplicate case name '" + name + "'");
                    }
                    current = new VectorCase(file, name);
                }
                else if (line == "end")
                {
                    if (current == null)
                    {
                        throw new InvalidDataException(file + ": 'end' outside a case");
                    }
                    cases.Add(current);
                    current = null;
                }
                else if (current != null)
                {
                    int eq = line.IndexOf('=');
                    if (eq < 0)
                    {
                        throw new InvalidDataException(file + ": bad line '" + line + "'");
                    }
                    current.Set(line.Substring(0, eq).Trim(), line.Substring(eq + 1).Trim());
                }
                else
                {
                    throw new InvalidDataException(file + ": line outside a case: '" + line + "'");
                }
            }
            if (current != null)
            {
                throw new InvalidDataException(file + ": case '" + current.Name + "' has no end");
            }
            if (!buildSeen)
            {
                throw new InvalidDataException(file + ": the '# build: " + Build + "' line is missing");
            }
            if (cases.Count == 0)
            {
                throw new InvalidDataException(file + ": holds no cases");
            }
            return cases;
        }

        public static VectorCase Find(string file, string name)
        {
            foreach (VectorCase c in Load(file))
            {
                if (c.Name == name)
                {
                    return c;
                }
            }
            throw new InvalidDataException(file + ": no case '" + name + "'");
        }

        /// <summary>Theory data: one row (the case name) per case of the file.</summary>
        public static IEnumerable<object[]> Names(string file)
        {
            foreach (VectorCase c in Load(file))
            {
                yield return new object[] { c.Name };
            }
        }
    }
}

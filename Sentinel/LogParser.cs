using System;
using System.Collections.Generic;
using System.Text;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Sentinel
{
    public class LogParser
    {
        private static readonly Regex TimestampRegex = new Regex(@"^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(?<sourceIp>\S+)\s+(?<username>\S+)\s+(?<eventType>.+)$", RegexOptions.Compiled);

        private static readonly Regex FailedRegex = new Regex(@"Failed password for (invalid user )?(\S+) from (\S+) port \d+", RegexOptions.Compiled);
        
        private static readonly Regex AcceptedRegex = new Regex(@"Accepted (\S+) for (\S+) from (\S+) port \d+", RegexOptions.Compiled);

        private static readonly Regex SudoRegex = new Regex(@"sudo:\s+(\S+)\s+:.*USER=(\S+)\s*;\s*COMMAND=(.+)$", RegexOptions.Compiled);

        private readonly int _year;

        public int IgnoredLines { get; private set; }

        public LogParser(int year)
        {
            _year = year;
        }

        public List<SecurityEvent> ParseFile(string path)
        {
            if (!File.Exists(path))
                throw new FileNotFoundException("File not found", path);

            var events = new List<SecurityEvent>();
            IgnoredLines = 0;

            foreach(string line in File.ReadLines(path))
            {
                if (string.IsNullOrEmpty(line) || string.IsNullOrWhiteSpace(line)) continue;

                SecurityEvent? ev = ParseLine(line);
                if(ev != null)
                    events.Add(ev);
                else
                    IgnoredLines++;
            }
            return events;
        }

        public SecurityEvent ParseLine(string line)
        {
            Match tm = TimestampRegex.Match(line);
            if (!tm.Success) return null;

            string stamp = _year + " " + tm.Groups[1].Value + " " + tm.Groups[2].Value + " " + tm.Groups[3].Value;
            if (!DateTime.TryParseExact(stamp, "yyyy MMM dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime time))
                return null;

            try
            {
                Match m = FailedRegex.Match(line);
                if (m.Success)
                    return new FailedLoginEvent(time, m.Groups[3].Value, m.Groups[2].Value, m.Groups[1].Success);
                m = AcceptedRegex.Match(line);
                if (m.Success)
                    return new SuccessfulLoginEvent(time, m.Groups[3].Value, m.Groups[2].Value, m.Groups[1].Value);
                m = SudoRegex.Match(line);
                if (m.Success)
                    return new PrivilegeEscalationEvent(time, "local", m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Value);
            }
            catch (ArgumentException)
            {
                return null;
            }
            return null;
        }
    }
}

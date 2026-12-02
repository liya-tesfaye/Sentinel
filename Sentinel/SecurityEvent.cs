using System;
using System.Collections.Generic;
using System.Text;
using Sentinel;

namespace Sentinel
{
    public abstract class SecurityEvent
    {
        private DateTime _timestamp;
        private string _sourceIp = "unkown";
        private string _username = "unkown";

        protected SecurityEvent(DateTime timestamp, string sourceIp, string username)
        {
            _timestamp = timestamp;
            _sourceIp = sourceIp;
            _username = username;
        }

        public DateTime Timestamp
        {
            get { return _timestamp; }
            private set {
                if(value == default)
                    throw new ArgumentException("Timestamp must be a real date/time.");
                _timestamp = value; }
        }

        public string SourceIp
        {
            get { return _sourceIp; }
            private set
            {
                if (string.IsNullOrWhiteSpace(value))
                    _sourceIp = "local";
                else if (value == "local" || System.Net.IPAddress.TryParse(value, out _))
                    _sourceIp = value;
                else
                    throw new ArgumentException($"'{value}' is not a valid IP address.");
            }
        }

        public string Username
        {
            get { return _username; }
            private set
            {
                if (string.IsNullOrWhiteSpace(value))
                    throw new ArgumentException("Username cannot be empty.");
                _username = value.Trim();
            }
        }

        public abstract string EventType { get; }

        public abstract string GetEventDetails();

        public override string ToString() =>     
            $"[{Timestamp:MMM dd HH:mm:ss}] {EventType,-22} {GetDescription()}";
      
    }
}

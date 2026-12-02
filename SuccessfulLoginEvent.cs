using System;
using System.Collections.Generic;
using System.Text;

namespace Sentinel
{
    public class SuccessfulLoginEvent : SecurityEvent
    {
        public string AuthMethod { get; }

        public SuccessfulLoginEvent(DateTime timestamp, string sourceIp, string username, string authMethod)
            : base(timestamp, sourceIp, username)
        {
            AuthMethod = authMethod;
        }

        public override string GetDescription()
        {
            return $"Successful login for user '{Username}' from {SourceIp} using authentication method '{AuthMethod}'";
        }

        public override string EventType => "Successful Login";

    }
}

using System;
using System.Collections.Generic;
using System.Text;

namespace Sentinel
{
    public class FailedLoginEvent : SecurityEvent
    {
        public bool InvalidUser { get; }

        public FailedLoginEvent(DateTime timestamp, string sourceIp, string username, bool invalidUser = false)
            : base(timestamp, sourceIp, username)
        {
            InvalidUser = invalidUser;
        }

        public override string GetDescription()
        {
            return $"Failed login for {(InvalidUser ? "NON-EXISTENT" : "existing")} user '{Username}' from {SourceIp}";
        }
        public override string EventType => "Failed Login";

    }
}

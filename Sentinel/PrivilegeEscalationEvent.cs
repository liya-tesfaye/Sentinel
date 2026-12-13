using System;
using System.Collections.Generic;
using System.Text;

namespace Sentinel
{
    public class PrivilegeEscalationEvent : SecurityEvent
    {
        public string TargetUser { get; }
        public string Command { get; }

        public PrivilegeEscalationEvent(DateTime timestamp, string sourceIp, string username, string targetUser, string command)
            : base(timestamp, sourceIp, username)
        {
            TargetUser = targetUser;
            Command = command;
        }

        public override string EventType => "Privilege Escalation";

        public override string GetDescription()
        {
            return $"User '{Username}' ran '{Command}' as '{TargetUser}'";
        }
    }
}

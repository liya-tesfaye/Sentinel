using System;
using System.Collections.Generic;
using System.Text;
using System.Linq;

namespace Sentinel
{
    internal class PrivilegeEscalationRule : IDetectionRule
    {
        private static readonly string[] ShellCommands = { "/bin/bash", "/bin/sh", "/bin/zsh", "su", "-i", "-s" };
        public string Name => "Privilege Escalation";

        public IEnumerable<Threat> Analyze(IReadOnlyList<SecurityEvent> events)
        {
            foreach (var command in events.OfType<PrivilegeEscalationEvent>())
            {
                if (command.TargetUser != "root")
                    continue;

                bool shell = ShellCommands.Any(cmd => command.Command.Contains(cmd, StringComparison.OrdinalIgnoreCase));

                yield return new Threat(Name, shell ? Severity.High : Severity.Low, command.SourceIp, command.Username, command.Timestamp, shell ?
                    "'" + command.Username + "' Opened a root shell using '" + command.Command + "'." : "'" + command.Username + "' ran '" + command.Command + "' as root.");
                   
            }
        }
    }
}

namespace Sentinel
{
    internal class Program
    {
        static void Main(string[] args)
        {
            List<SecurityEvent> events = new()
            {
                new FailedLoginEvent(DateTime.Now, "203.0.113.5", "admin", invalidUser: true),
                new SuccessfulLoginEvent(DateTime.Now, "10.0.0.5", "alice", "publickey"),
                new PrivilegeEscalationEvent(DateTime.Now, "10.0.0.5", "alice", "root", "/bin/bash")
            };

            foreach (SecurityEvent e in events)   // parent-type reference...
                Console.WriteLine(e);
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace OpenPER.Core.Storage
{
    [DataContract]
    public sealed class ScheduledScanTask
    {
        [DataMember(Order = 1)] public string Id = Guid.NewGuid().ToString("N");
        [DataMember(Order = 2)] public string Name = "Análisis programado";
        [DataMember(Order = 3)] public List<string> Targets = new List<string>();
        [DataMember(Order = 4)] public string Frequency = "Diario"; // Diario | Semanal | Manual
        [DataMember(Order = 5)] public string RunTime = "12:00";      // HH:mm
        [DataMember(Order = 6)] public bool Enabled = true;
        [DataMember(Order = 7)] public string LastRunUtc = string.Empty;
        [DataMember(Order = 8)] public string LastResult = "Pendiente";
    }

    [DataContract]
    internal sealed class ScheduledTaskCollection
    {
        [DataMember(Order = 1)] public List<ScheduledScanTask> Tasks = new List<ScheduledScanTask>();
    }

    public static class ScheduledTaskStore
    {
        private static readonly object Sync = new object();

        public static string TasksFile
        {
            get { return Path.Combine(AppPaths.DataDir, "tasks.json"); }
        }

        public static List<ScheduledScanTask> Load()
        {
            lock (Sync)
            {
                try
                {
                    if (File.Exists(TasksFile))
                    {
                        using (FileStream fs = File.OpenRead(TasksFile))
                        {
                            DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(ScheduledTaskCollection));
                            ScheduledTaskCollection data = (ScheduledTaskCollection)ser.ReadObject(fs);
                            if (data != null && data.Tasks != null)
                                return data.Tasks;
                        }
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo leer tasks.json: " + ex.Message);
                }
                return new List<ScheduledScanTask>();
            }
        }

        public static void Save(List<ScheduledScanTask> tasks)
        {
            lock (Sync)
            {
                try
                {
                    AppPaths.EnsureLayout();
                    ScheduledTaskCollection data = new ScheduledTaskCollection();
                    data.Tasks = tasks ?? new List<ScheduledScanTask>();
                    using (MemoryStream ms = new MemoryStream())
                    {
                        DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(ScheduledTaskCollection));
                        ser.WriteObject(ms, data);
                        File.WriteAllText(TasksFile, Encoding.UTF8.GetString(ms.ToArray()), new UTF8Encoding(false));
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Error("No se pudo guardar tasks.json: " + ex.Message);
                }
            }
        }
    }
}

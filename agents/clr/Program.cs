using System;
using System.IO;
using System.Text;
using Microsoft.Diagnostics.Runtime;

// Guardian .NET 内存马深度检测 (Option C, ClrMD)。
// 用 ClrMD 被动读取目标 .NET 进程(w3wp/dotnet/iisexpress)的 CLR，枚举「内存加载的程序集」：
//   非磁盘文件 + 非 Reflection.Emit(IsDynamic=false) = 典型 Assembly.Load(byte[]) 内存马加载，
//   可避开 Razor 视图 / EF 代理等合法的 Emit 动态程序集，控制误报。
// 结果 JSON 写入 outfile，供 Guardian(Go) 读取。
class Program
{
    static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: clrscan <pid> <outfile>");
            return 2;
        }
        int pid;
        if (!int.TryParse(args[0], out pid)) { return 2; }
        string outFile = args[1];

        var sb = new StringBuilder();
        sb.Append("[");
        bool first = true;
        try
        {
            using (var dt = DataTarget.AttachToProcess(pid, false))
            {
                foreach (var clrInfo in dt.ClrVersions)
                {
                    ClrRuntime rt;
                    try { rt = clrInfo.CreateRuntime(); } catch { continue; }
                    foreach (var module in rt.EnumerateModules())
                    {
                        try
                        {
                            string name = module.Name ?? "";
                            string asm = module.AssemblyName ?? "";
                            if (module.IsDynamic) continue;               // Reflection.Emit(Razor/EF 等)多为良性，跳过
                            if (!string.IsNullOrEmpty(name) && File.Exists(name)) continue; // 有磁盘文件 = 正常加载
                            // 非 Emit + 无磁盘 = Assembly.Load(byte[]) 内存加载，.NET 内存马典型特征
                            if (!first) sb.Append(",");
                            first = false;
                            sb.Append("{\"module\":\"").Append(Esc(name)).Append("\",")
                              .Append("\"assembly\":\"").Append(Esc(asm)).Append("\"}");
                        }
                        catch { }
                    }
                }
            }
        }
        catch (Exception e)
        {
            try { File.WriteAllText(outFile, "{\"error\":\"" + Esc(e.Message) + "\"}"); } catch { }
            return 1;
        }
        sb.Append("]");
        try { File.WriteAllText(outFile, sb.ToString()); } catch { }
        return 0;
    }

    static string Esc(string x)
    {
        if (x == null) return "";
        return x.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }
}

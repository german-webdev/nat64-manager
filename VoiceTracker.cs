using System.Text;
using System.Text.RegularExpressions;
namespace NAT64Manager;

// Follow complete log records. Only a transport event can replace or withdraw a route.
internal sealed class VoiceTracker
{
    const int Window=16*1024*1024;
    long offset;
    DateTime created;
    string pending="", thread="";
    byte[] edge=[];
    internal string? Current {get;private set;}
    internal void Reset(){
        offset=0;created=default;pending=thread="";edge=[];Current=null;
    }
    static readonly Regex Event=new(
        @"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+\] \[(\d+)\] \(udp_socket\.cpp:\d+\): (TryConnect: |Disconnect\b)",
        RegexOptions.CultureInvariant|RegexOptions.NonBacktracking);
    void Consume(string line){
        if(!line.Contains("(udp_socket.cpp:",StringComparison.Ordinal))return;
        var hit=Event.Match(line);
        if(!hit.Success)return;
        var id=hit.Groups[1].Value;
        if(hit.Groups[2].Value=="Disconnect"){
            if(thread==id){Current=null;thread="";}
        }else{
            thread=id;Current=Targets.ParseVoice(line);
        }
    }
    internal string? Read(string path,DateTime sessionStart){
        try{
            using var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            long end=f.Length;
            var birth=File.GetCreationTimeUtc(f.SafeFileHandle);
            bool rotated=created!=birth || end<offset;
            if(!rotated && edge.Length>0){
                f.Position=offset-edge.Length;
                Span<byte> check=stackalloc byte[edge.Length];
                f.ReadExactly(check);rotated=!check.SequenceEqual(edge);
            }
            if(rotated){
                offset=0;pending="";edge=[];created=birth;
                // Keep a live endpoint across log rotation, but never replay a previous process.
                if(File.GetLastWriteTimeUtc(f.SafeFileHandle)<sessionStart.AddSeconds(-5)){
                    offset=end;return Current;
                }
            }
            if(end==offset)return Current;
            if(end-offset>Window){offset=end-Window;pending="";}
            f.Position=offset;
            var data=new byte[(int)(end-offset)];
            f.ReadExactly(data);
            string block=pending+Encoding.UTF8.GetString(data);
            int start=0, stop;
            while((stop=block.IndexOf('\n',start))>=0){
                if(stop-start<8192)Consume(block[start..stop]);
                start=stop+1;
            }
            pending=block.Length-start<=8192?block[start..]:"";
            offset=end;
            edge=data[^Math.Min(64,data.Length)..];
        }catch(IOException){}catch(UnauthorizedAccessException){}
        return Current;
    }
}

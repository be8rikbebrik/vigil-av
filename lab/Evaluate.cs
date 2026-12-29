using System;
using System.IO;
using Vigil;
class Evaluate
{
    static int Main(string[] args)
    {
        var risk=new PeRisk(File.ReadAllBytes(args[0]));
        var features=new float[PeFeatures.Width];
        int tp=0,fp=0,tn=0,fn=0;
        double max=0;
        using(var file=new BinaryReader(File.OpenRead(args[1]))) {
            while(file.BaseStream.Position<file.BaseStream.Length) {
                for(int i=0;i<features.Length;i++) features[i]=file.ReadSingle();
                double expected=file.ReadDouble();
                int label=file.ReadByte();
                double actual=risk.Score(features);
                max=Math.Max(max,Math.Abs(actual-expected));
                if(actual>=risk.Threshold) { if(label==1) tp++; else fp++; }
                else { if(label==1) fn++; else tn++; }
            }
        }
        Console.WriteLine("C# follow-up vectors {0} TP {1} FP {2} TN {3} FN {4} max_delta {5:E}",tp+fp+tn+fn,tp,fp,tn,fn,max);
        return max<1e-10 && tp+fp+tn+fn>0?0:1;
    }
}

using System;
using System.IO;
using System.Text;
using System.Threading;

namespace Vigil
{
    // Bounded, read-only PE feature extractor. Nothing in the input is executed or mapped as an image.
    internal static class PeFeatures
    {
        public const int Width=693;
        static readonly string[] Names={".text",".data",".rdata",".reloc",".rsrc",".idata",".pdata",".tls"};
        static readonly int[] Directories={0,1,2,3,4,5,6,9,10,12,13,14};
        static readonly int[] Flags={0x2000,0x1000,0x20,1,0x200};
        static readonly int[] DllFlags={0x40,0x100,0x400,0x4000,0x20};
        static readonly int[] Dwords={4,8,12,16,20,32};
        static readonly int[] Words={40,42,44,46,48,50};
        static int U16(byte[] b,int at) { return BitConverter.ToUInt16(b,at); }
        static uint U32(byte[] b,int at) { return BitConverter.ToUInt32(b,at); }

        static readonly double[] Entropy=MakeEntropy();
        static double[] MakeEntropy()
        {
            var values=new double[2049];
            for(int count=1;count<values.Length;count++){
                double p=count/2048.0;
                values[count]=-4*p*Math.Log(p,2);
            }
            return values;
        }
        // Count runs and two adjacent 1 KiB blocks in a single pass.
        static void Expanded(byte[] b,int length,int table,int sections,float[] output,ref int off,CancellationToken cancel)
        {
            var chars=new int[96];
            var previous=new int[16];var current=new int[16];
            var local=new int[256];
            int strings=0,total=0,run=0,weighted=0;
            for(int start=0;start<length;start+=1024) {
                cancel.ThrowIfCancellationRequested();
                int end=Math.Min(start+1024,length);
                for(int j=start;j<end;j++){
                    int x=b[j];
                    current[x>>4]++;
                    if(x>=32 && x<128){
                        run++;
                        if(run==5){
                            strings++;total+=5;
                            for(int z=j-4;z<=j;z++)chars[b[z]-32]++;
                        } else if(run>5){total++;chars[x-32]++;}
                    } else run=0;
                }
                if((length<2048 && end==length) || (start>0 && end==start+1024)){
                    double entropy=0;
                    for(int j=0;j<16;j++)entropy+=Entropy[previous[j]+current[j]];
                    int pos=Math.Min(15,(int)entropy)*16;
                    for(int j=0;j<16;j++)local[pos+j]+=previous[j]+current[j];
                    weighted+=Math.Min(length,2048);
                }
                var swap=previous; previous=current; current=swap;
                Array.Clear(current,0,16);
            }
            output[off++]=strings;output[off++]=total;
            output[off++]=(float)((double)total/length);
            output[off++]=(float)((double)total/Math.Max(strings,1));
            foreach(int n in chars)output[off++]=(float)((double)n/Math.Max(total,1));
            foreach(int n in local)output[off++]=(float)((double)n/Math.Max(weighted,1));
            for(int j=0;j<5;j++) {
                int p=table+j*40;
                uint size=j<sections?U32(b,p+16):0;
                uint virt=j<sections?U32(b,p+8):0;
                output[off++]=size;output[off++]=virt;
                output[off++]=(float)((double)size/length);
                output[off++]=(float)((double)virt/length);
            }
        }

        public static float[] Read(byte[] data,int length,CancellationToken cancel)
        {
            if(length<128 || length>data.Length || data[0]!='M' || data[1]!='Z') return null;
            int pe=BitConverter.ToInt32(data,60);
            if(pe<64 || pe>length-24 || U32(data,pe)!=0x4550) return null;
            int machine=U16(data,pe+4), count=U16(data,pe+6), optSize=U16(data,pe+20);
            int opt=pe+24, table=opt+optSize;
            if((machine!=0x14c && machine!=0x8664) || count<1 || count>96 ||
               optSize<96 || table>length-count*40) return null;
            int magic=U16(data,opt);
            if(magic!=267 && magic!=523) return null;
            bool wide=magic==523;
            int dir=wide?112:96;
            if(optSize<dir) return null;
            int flags=U16(data,pe+22), dllFlags=U16(data,opt+70), sub=U16(data,opt+68);
            var f=new float[Width];
            int i=0;
            f[i++]=length; f[i++]=pe; f[i++]=count; f[i++]=U32(data,pe+16); f[i++]=optSize;
            f[i++]=wide?1:0; f[i++]=U32(data,opt+64)!=0?1:0; f[i++]=sub==2?1:0; f[i++]=sub==3?1:0;
            foreach(int flag in Flags) f[i++]=(flags&flag)!=0?1:0;
            foreach(int flag in DllFlags) f[i++]=(dllFlags&flag)!=0?1:0;
            f[i++]=data[opt+2]; f[i++]=data[opt+3];
            foreach(int off in Dwords) f[i++]=U32(data,opt+off);
            foreach(int off in Words) f[i++]=U16(data,opt+off);
            f[i++]=U32(data,opt+56); f[i++]=U32(data,opt+60);
            for(int j=0;j<4;j++) f[i++]=wide?(float)BitConverter.ToUInt64(data,opt+72+8*j):U32(data,opt+72+4*j);
            uint declared=U32(data,opt+dir-4);
            foreach(int index in Directories) {
                f[i++]=(index<declared && dir+8*(index+1)<=optSize)?U32(data,opt+dir+index*8+4):0;
            }
            int executable=0, writable=0;
            for(int s=0;s<count;s++){
                int off=table+40*s;
                string name=Encoding.ASCII.GetString(data,off,8).TrimEnd('\0');
                int ni=Array.IndexOf(Names,name);
                if(ni>=0) f[i+ni]=1;
                uint characteristics=U32(data,off+36);
                if((characteristics&0x20000000)!=0) executable++;
                if((characteristics&0x80000000)!=0) writable++;
            }
            i+=Names.Length; f[i++]=executable; f[i++]=writable;
            var hist=new int[256];
            for(int k=0;k<length;k++) {
                if((k&0xfffff)==0) cancel.ThrowIfCancellationRequested();
                hist[data[k]]++;
            }
            for(int j=0;j<256;j++) f[i++]=(float)((double)hist[j]/length);
            Expanded(data,length,table,count,f,ref i,cancel);
            if(i!=Width) throw new InvalidOperationException("Ошибка подготовки признаков PE.");
            return f;
        }
    }

    internal sealed class PeRisk
    {
        sealed class Node
        {
            public int index;
            public double cut;
            public Node left,right;
        }
        readonly Node[] forest;
        readonly double threshold;
        public double Threshold {get{return threshold;}}
        public int TreeCount {get{return forest.Length;}}
        int count;
        public PeRisk(byte[] model)
        {
            using(var r=new BinaryReader(new MemoryStream(model,false))) {
                if(Encoding.ASCII.GetString(r.ReadBytes(4))!="VPE2" || r.ReadInt32()!=PeFeatures.Width)
                    throw new InvalidDataException("Версия модели не поддерживается.");
                int trees=r.ReadInt32();
                threshold=r.ReadDouble();
                if(trees<1 || trees>4096 || !(threshold>0 && threshold<1)) throw new InvalidDataException("Некорректная модель PE.");
                forest=new Node[trees];
                for(int t=0;t<trees;t++) forest[t]=ReadTree(r,0);
                if(r.BaseStream.Position!=model.Length) throw new InvalidDataException("Лишние данные в модели.");
            }
        }
        Node ReadTree(BinaryReader r,int depth)
        {
            if(depth>16 || ++count>400000) throw new InvalidDataException("Превышено ограничение дерева классификатора.");
            var n=new Node {index=r.ReadInt32(),cut=r.ReadDouble()};
            if(n.index < -1 || n.index>=PeFeatures.Width || double.IsNaN(n.cut) || double.IsInfinity(n.cut))
                throw new InvalidDataException("Некорректный узел дерева.");
            if(n.index!=-1){n.left=ReadTree(r,depth+1);n.right=ReadTree(r,depth+1);}
            return n;
        }
        public double Score(float[] values)
        {
            double raw=0;
            foreach(var root in forest) {
                var node=root;
                while(node.index>=0) node=values[node.index]<=node.cut?node.left:node.right;
                raw+=node.cut;
            }
            return 1/(1+Math.Exp(-raw));
        }
    }
}

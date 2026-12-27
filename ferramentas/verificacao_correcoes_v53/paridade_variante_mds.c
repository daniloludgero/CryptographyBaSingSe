#include <stdio.h>
#include <stdint.h>
int core_ref(const uint16_t*,const uint16_t*,const uint16_t*,int,int,uint16_t,uint16_t*)
    __asm__("ref_rsd_s_v5_core_ct");
int core_var(const uint16_t*,const uint16_t*,const uint16_t*,int,int,uint16_t,uint16_t*)
    __asm__("var_rsd_s_v5_core_ct");
int main(void){
  uint64_t s=0x243F6A8885A308D3ull;
  #define RND() (s^=s<<13,s^=s>>7,s^=s<<17,(uint16_t)s)
  int total=0, iguais=0;
  for(int caso=0; caso<200; ++caso){
    for(int R=1;R<=8;++R){
      uint16_t in[32],rk[9*32],rc[8],a[32],b[32];
      for(int i=0;i<32;i++)in[i]=RND();
      for(int i=0;i<(R+1)*32;i++)rk[i]=RND();
      for(int i=0;i<R;i++)rc[i]=RND();
      int ra=core_ref(in,rk,rc,R,-1,0,a);
      int rb=core_var(in,rk,rc,R,-1,0,b);
      ++total;
      int ok = (ra==rb);
      for(int i=0;i<32;i++) if(a[i]!=b[i]) ok=0;
      if(ok) ++iguais;
    }
  }
  printf("{\"casos\":%d,\"identicos\":%d}\n",total,iguais);
  return iguais==total?0:1;
}

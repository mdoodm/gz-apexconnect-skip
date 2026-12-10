/* Host tests: patterns vs the real exe copy, build gate, and the keeper loop against a fake manager.
   usage: harness gz.exe */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <strings.h>
#include "../src/gz_core.h"
static int fails;
#define CHECK(c,m) do{ if(!(c)){printf("FAIL: %s\n",m);fails++;} else printf("ok:   %s\n",m);}while(0)
static uint32_t u32(const uint8_t*p){uint32_t v;memcpy(&v,p,4);return v;}
static uint16_t u16(const uint8_t*p){return p[0]|p[1]<<8;}

/* ---- ops ---- */
static char logbuf[16384];
static void tlog(const char *f,...){va_list a;size_t n=strlen(logbuf);va_start(a,f);vsnprintf(logbuf+n,sizeof logbuf-n,f,a);va_end(a);strcat(logbuf,"\n");}
static void tsleep(int ms){usleep(ms*1000);}
static unsigned tnow(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (unsigned)(t.tv_sec*1000u+t.tv_nsec/1000000);}
static int readable_all(const void*p,size_t l){(void)p;(void)l;return 1;}
static int readable_none(const void*p,size_t l){(void)p;(void)l;return 0;}
static const gz_ops OPS={tsleep,tnow,tlog,readable_all};

/* ---- fake manager: 0x2d0 bytes, sentinel pattern so stray writes are visible ---- */
static uint8_t mgr[0x2d0], mgr_ref[0x2d0];
static uint8_t *volatile slot;
static void mgr_reset(void){for(int i=0;i<(int)sizeof mgr;i++)mgr[i]=(uint8_t)(i*7+3);mgr[0x44]=0;mgr[0x3e]=0;memcpy(mgr_ref,mgr,sizeof mgr);logbuf[0]=0;}
static int only44_changed(void){ int ok=1; for(int i=0;i<(int)sizeof mgr;i++) if(i!=0x44&&mgr[i]!=mgr_ref[i])ok=0; return ok; }
static void *late_publish(void*a){usleep(*(int*)a*1000);slot=mgr;return 0;}
static void *clearer(void*a){(void)a;for(int i=0;i<3;i++){usleep(120000);mgr[0x44]=0;}return 0;}

int main(int argc,char**argv){
  FILE*f=fopen(argc>1?argv[1]:"../work/gz.exe","rb"); if(!f){puts("cannot open exe");return 2;}
  fseek(f,0,SEEK_END); long sz=ftell(f); rewind(f);
  uint8_t*b=malloc(sz); if(fread(b,1,sz,f)!=(size_t)sz)return 2; fclose(f);
  uint32_t pe=u32(b+0x3c); int ns=u16(b+pe+6); uint32_t opt=u16(b+pe+20);
  const uint8_t*sh=b+pe+24+opt; uint32_t va=0,raw=0,vs=0;
  for(int i=0;i<ns;i++,sh+=40) if(!memcmp(sh,".text",6)){vs=u32(sh+8);va=u32(sh+12);raw=u32(sh+20);}
  const uint8_t*T=b+raw; size_t first;
  printf("--- patterns vs exe ---\n");
  CHECK(gz_scan(T,vs,GZ_PA.pat,GZ_PA.mask,GZ_PA.len,&first)==1 && first+va==GZ_PA.rva,"PA unique at 0xa0327e");
  size_t pa_off=first;
  CHECK(T[pa_off+3]==0x75,"PA patch byte is 75");
  CHECK(gz_scan(T,vs,GZ_PB.pat,GZ_PB.mask,GZ_PB.len,&first)==1 && first+va==GZ_PB.rva,"PB unique at 0xa031c6");
  size_t pb_off=first;
  CHECK(T[pb_off+12]==0x0F&&T[pb_off+13]==0x85,"PB patch site is 0F 85");
  CHECK(gz_scan(T,vs,GZ_GL_PAT,GZ_GL_MASK,sizeof GZ_GL_PAT,&first)==1 && first+va==0x764c20,"GL anchor unique at 0x764c20");
  /* whole-file too */
  CHECK(gz_scan(b,sz,GZ_PA.pat,GZ_PA.mask,GZ_PA.len,&first)==1,"PA unique in whole file");
  CHECK(gz_scan(b,sz,GZ_PB.pat,GZ_PB.mask,GZ_PB.len,&first)==1,"PB unique in whole file");
  uint8_t*c=malloc(vs); memcpy(c,T,vs);
  /* patch simulation */
  CHECK(gz_poke(c+pa_off,&GZ_PA)&&c[pa_off+3]==0xEB,"PA poke 75->EB");
  CHECK(gz_scan(c,vs,GZ_PA.pat,GZ_PA.mask,GZ_PA.len,&first)==0,"PA gone after patch (no double patch)");
  CHECK(!gz_poke(c+pa_off,&GZ_PA),"PA poke refuses when old byte differs");
  /* PB: patched branch must have same destination as the old jne */
  { uint8_t *s=c+pb_off; int32_t rel=(int32_t)u32(s+14); uint32_t old_end=pb_off+18; size_t tgt_old=old_end+rel;
    CHECK(gz_poke(s,&GZ_PB)&&s[12]==0x90&&s[13]==0xE9,"PB poke 0F 85 -> 90 E9");
    int32_t rel2=(int32_t)u32(s+14); size_t tgt_new=pb_off+13+5+rel2;
    CHECK(tgt_new==tgt_old && tgt_old+va==0xa032b7,"PB jmp lands on same target 0xa032b7 as the original jne (rel32 unchanged)");
    CHECK(gz_scan(c,vs,GZ_PB.pat,GZ_PB.mask,GZ_PB.len,&first)==0,"PB gone after patch"); }
  memcpy(c,T,vs); memcpy(c+8,T+pa_off,GZ_PA.len);
  CHECK(gz_scan(c,vs,GZ_PA.pat,GZ_PA.mask,GZ_PA.len,&first)==2,"duplicate PA -> 2 matches (proxy aborts)");
  memcpy(c,T,vs); c[pb_off+9]^=1;
  CHECK(gz_scan(c,vs,GZ_PB.pat,GZ_PB.mask,GZ_PB.len,&first)==0,"mutated PB byte -> not found");
  memcpy(c,T,vs); c[pb_off+5]^=0xff;
  CHECK(gz_scan(c,vs,GZ_PB.pat,GZ_PB.mask,GZ_PB.len,&first)==1,"masked rel32 change still matches");

  printf("--- build gate / global derivation ---\n");
  const char*why; uint32_t g=0;
  CHECK(gz_resolve_global(b,T,vs,va,&g,&why)&&g==0x2abebe8,"verified build: global derived = 0x2abebe8");
  uint8_t hdr[0x400]; memcpy(hdr,b,sizeof hdr);
  hdr[pe+8]^=1;
  CHECK(!gz_resolve_global(hdr,T,vs,va,&g,&why),"wrong PE timestamp -> refused");printf("      why: %s\n",why);
  memcpy(hdr,b,sizeof hdr); hdr[pe+24+56+3]^=1;
  CHECK(!gz_resolve_global(hdr,T,vs,va,&g,&why),"wrong SizeOfImage -> refused");
  memcpy(c,T,vs); c[0x764c20-va+3]^=1; /* corrupt anchor */
  CHECK(!gz_resolve_global(b,c,vs,va,&g,&why),"anchor missing -> refused");printf("      why: %s\n",why);
  memcpy(c,T,vs); { size_t o=0x764c20-va; int32_t d=(int32_t)u32(c+o+18)+0x100; memcpy(c+o+18,&d,4); }
  CHECK(!gz_resolve_global(b,c,vs,va,&g,&why),"anchor loads disagree -> refused");printf("      why: %s\n",why);
  CHECK(!gz_resolve_global(b,c,vs,va+0x1000,&g,&why),"shifted text RVA (other layout) -> refused");printf("      why: %s\n",why);

  printf("--- keeper vs fake manager ---\n");
  gz_keep_cfg k={0,20,300,2000,5000};
  /* 1 normal: pointer appears late, byte cleared 3 times, then stable */
  mgr_reset(); slot=NULL; pthread_t t1,t2; int dly=250; pthread_create(&t1,0,late_publish,&dly); pthread_create(&t2,0,clearer,0);
  int r=gz_keep_run(&slot,&k,&OPS,NULL); pthread_join(t1,0); pthread_join(t2,0);
  CHECK(r==GZ_K_STABLE,"normal: ends stable");
  CHECK(mgr[0x44]==1,"normal: +0x44 == 1"); CHECK(only44_changed(),"normal: no other manager byte touched (+0x3e still 0)");
  CHECK(strstr(logbuf,"writing 1 (write #2)")!=0,"normal: re-set after clear is logged"); 
  /* 2 byte already 1 from the start: no write */
  mgr_reset(); mgr[0x44]=1; mgr_ref[0x44]=1; slot=mgr; r=gz_keep_run(&slot,&k,&OPS,NULL);
  CHECK(r==GZ_K_STABLE&&!strstr(logbuf,"writing 1"),"already 1: stable with zero writes");
  /* 3 dry run */
  mgr_reset(); slot=mgr; k.dry_run=1; r=gz_keep_run(&slot,&k,&OPS,NULL); k.dry_run=0;
  CHECK(r==GZ_K_DRYRUN&&mgr[0x44]==0&&only44_changed(),"dry_run: nothing written");
  CHECK(strstr(logbuf,"dry_run=1")!=0,"dry_run: decision logged");
  /* 4 manager never appears */
  mgr_reset(); slot=NULL; k.wait_ms=200; r=gz_keep_run(&slot,&k,&OPS,NULL); k.wait_ms=2000;
  CHECK(r==GZ_K_NOMGR&&mgr[0x44]==0,"null forever: gives up, writes nothing");
  /* 5 unreadable pointer */
  { gz_ops bad=OPS; bad.readable=readable_none; mgr_reset(); slot=mgr; k.wait_ms=200; r=gz_keep_run(&slot,&k,&bad,NULL); k.wait_ms=2000;
    CHECK(r==GZ_K_NOMGR&&mgr[0x44]==0,"unreadable pointer: never dereferenced for write"); }
  /* 6 max time cap while the byte keeps being cleared */
  { k.max_ms=300; k.stable_ms=100000; mgr_reset(); slot=mgr; r=gz_keep_run(&slot,&k,&OPS,NULL); k.max_ms=5000; k.stable_ms=300;
    CHECK(r==GZ_K_MAXTIME,"max_ms cap honoured"); }
  /* 7 stop flag */
  { volatile int stop=1; mgr_reset(); slot=mgr; r=gz_keep_run(&slot,&k,&OPS,&stop); CHECK(r==GZ_K_STOPPED&&mgr[0x44]==0,"stop flag honoured before any write"); }
  /* 8 manager pointer replaced (re-created) */
  { static uint8_t mgr2[0x2d0]; mgr_reset(); memset(mgr2,0,sizeof mgr2); slot=mgr; k.stable_ms=250;
    pthread_t t; int d=120; pthread_create(&t,0,late_publish,&d); /* sets slot=mgr again: no change; use direct swap instead */ pthread_join(t,0);
    slot=mgr2; r=gz_keep_run(&slot,&k,&OPS,NULL); CHECK(r==GZ_K_STABLE&&mgr2[0x44]==1,"works on any manager object the global points at"); k.stable_ms=300; }

  printf("--- export coverage ---\n");
  { /* every XINPUT9_1_0 import of the exe must be exported by the proxy (names in xinput9_1_0.def) */
    static const char *EXPORTS[]={"XInputGetState","XInputSetState","XInputGetCapabilities","XInputGetDSoundAudioDeviceGuids"};
    uint32_t impva=u32(b+pe+24+0x70+8); /* import dir RVA (PE32+ data dir 1) */
    const uint8_t*s2=b+pe+24+opt; int found=0,covered=0,ordinal=0;
    #define RVA2OFF(r) ({uint32_t _r=(r),_o=0;const uint8_t*q=b+pe+24+opt;for(int _i=0;_i<ns;_i++,q+=40){uint32_t v=u32(q+12),sz=u32(q+8);if(_r>=v&&_r<v+sz){_o=_r-v+u32(q+20);break;}}_o;})
    (void)s2;
    for(const uint8_t*d=b+RVA2OFF(impva);u32(d+12);d+=20){
      if(strncasecmp((const char*)b+RVA2OFF(u32(d+12)),"XINPUT9_1_0.dll",16))continue;
      uint32_t th=u32(d)?u32(d):u32(d+16);
      for(const uint8_t*t=b+RVA2OFF(th);t[0]||t[1]||t[2]||t[3];t+=8){
        if(t[7]&0x80){ordinal++;continue;}
        const char*nm=(const char*)b+RVA2OFF(u32(t))+2; found++;
        int ok=0;for(unsigned i=0;i<sizeof EXPORTS/sizeof*EXPORTS;i++)if(!strcmp(nm,EXPORTS[i]))ok=1;
        covered+=ok; printf("      import %s: %s\n",nm,ok?"exported":"MISSING");
      }
    }
    CHECK(found>=2&&covered==found,"every XINPUT9_1_0 import of the exe is exported by the proxy");
    CHECK(ordinal==0,"exe imports XINPUT9_1_0 by name only (no ordinal imports)");
  }
  printf("--- host blocking: list matcher ---\n");
  { const char*L="tracking2.avalanchestudios.com, metrics-web.avalanchestudios.com";
    CHECK(gz_host_listed(L,"tracking2.avalanchestudios.com"),"listed host matches");
    CHECK(gz_host_listed(L,"METRICS-WEB.AvalancheStudios.com"),"match is case-insensitive");
    CHECK(!gz_host_listed(L,"genzero-social.avalanchestudios.com"),"account service is not blocked");
    CHECK(!gz_host_listed(L,"genzero-cdn.avalanchestudios.com"),"CDN is not blocked");
    CHECK(!gz_host_listed(L,"tracking2.avalanchestudios.com.evil.example"),"no prefix match");
    CHECK(!gz_host_listed(L,"xtracking2.avalanchestudios.com"),"no suffix match for plain entries");
    CHECK(!gz_host_listed(L,"avalanchestudios.com"),"parent domain not matched");
    CHECK(!gz_host_listed("",  "tracking2.avalanchestudios.com"),"empty list blocks nothing");
    CHECK(!gz_host_listed(NULL,"x"),"NULL list blocks nothing");
    CHECK(!gz_host_listed(L,""),"empty host blocks nothing");
    CHECK(gz_host_listed("a.test;b.test\tc.test\n d.test","c.test") && gz_host_listed("a.test;b.test\tc.test\n d.test","d.test"),"separators , ; space tab newline");
    CHECK(gz_host_listed("*.avalanchestudios.com","tracking2.avalanchestudios.com"),"wildcard matches a subdomain");
    CHECK(!gz_host_listed("*.avalanchestudios.com","avalanchestudios.com"),"wildcard does not match the bare domain");
    CHECK(!gz_host_listed("*.","a.b") && !gz_host_listed("*","a.b"),"degenerate wildcards match nothing");
  }
  printf("--- host blocking: IAT slot finder on a mapped copy of the exe ---\n");
  { uint32_t soi=u32(b+pe+24+56), soh=u32(b+pe+24+60); uint8_t*img=calloc(1,soi);
    memcpy(img,b,soh); const uint8_t*q=b+pe+24+opt;
    for(int i=0;i<ns;i++,q+=40){uint32_t v=u32(q+12),rs=u32(q+16),rp=u32(q+20); if(rs&&(uint64_t)v+rs<=soi&&(uint64_t)rp+rs<=(uint64_t)sz)memcpy(img+v,b+rp,rs);}
    uint64_t*s1=gz_iat_slot(img,"WINHTTP.dll","WinHttpConnect");
    CHECK(s1!=NULL,"finds WinHttpConnect in the WINHTTP.dll import table");
    if(s1){ uint32_t rva=(uint32_t)(*s1); const char*nm=(const char*)img+rva+2;
      CHECK(!strcmp(nm,"WinHttpConnect"),"slot holds the hint/name entry of WinHttpConnect (unbound image)");
      CHECK((const uint8_t*)s1>=img&&(const uint8_t*)s1+8<=img+soi,"slot lies inside the image"); }
    CHECK(gz_iat_slot(img,"winhttp.DLL","winhttpconnect")!=NULL,"dll and function names match case-insensitively");
    CHECK(gz_iat_slot(img,"WINHTTP.dll","WinHttpConnectX")==NULL,"unknown function: NULL");
    CHECK(gz_iat_slot(img,"WINHTTPX.dll","WinHttpConnect")==NULL,"unknown dll: NULL");
    CHECK(gz_iat_slot(img,"XINPUT9_1_0.dll","WinHttpConnect")==NULL,"function in the wrong dll: NULL");
    CHECK(gz_iat_slot(img,"XINPUT9_1_0.dll","XInputGetState")!=NULL,"finder also works for another dll");
    CHECK(gz_iat_slot(NULL,"WINHTTP.dll","WinHttpConnect")==NULL,"NULL image: NULL");
    { uint8_t*bad=malloc(soi); memcpy(bad,img,soi); bad[0]='X'; CHECK(gz_iat_slot(bad,"WINHTTP.dll","WinHttpConnect")==NULL,"bad MZ: NULL");
      memcpy(bad,img,soi); bad[pe]='X'; CHECK(gz_iat_slot(bad,"WINHTTP.dll","WinHttpConnect")==NULL,"bad PE signature: NULL");
      memcpy(bad,img,soi); memset(bad+u32(b+pe+24+0x70+8),0xff,64); CHECK(gz_iat_slot(bad,"WINHTTP.dll","WinHttpConnect")==NULL,"garbage import descriptors: NULL, no overrun");
      memcpy(bad,img,soi); { uint32_t o=pe+24+0x70+8; uint32_t big=soi+0x1000; memcpy(bad+o,&big,4); } CHECK(gz_iat_slot(bad,"WINHTTP.dll","WinHttpConnect")==NULL,"import dir RVA outside the image: NULL");
      free(bad); }
    free(img); }

  printf("\n%s (%d failures)\n",fails?"FAILED":"ALL PASSED",fails);
  return fails?1:0;
}

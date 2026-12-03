/* Major 7 metadata-only peer. No keylog, key/session export, or payload logging.
 * DTLS single-peer API follows OpenSSL 4.1 demos/dtlsecho/main.c.
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <dlfcn.h>

typedef struct {
 uint64_t t0,cb,ce,done,cpu0,cpu1,tx,rx,datagrams,logical[2][256],event_ns[4096],event_bytes[4096];
 int event_dir[4096],events,event_overflow;
 int sh,psk,share,group,hrr,cert,cv,sig,alert,ok,reused,verify,version,tickets;
 int mtu_rc,no_query,timer_calls; uint64_t timer_ns[256]; unsigned timer_prev[256],timer_next[256];
 unsigned ch_total,ch_psk_identity_count,ch_ticket_bytes,ch_binders_vector,ch_binder_bytes,ch_keyshare_ext,ch_keyexchange_bytes,ch_keyshare_count;
 unsigned ticket_bytes,gen_calls,gen_peer_present,gen_peer_der,gen_session_der; uint64_t gen_options;unsigned gen_early_data;
 int seen[2][256][256];
} Metrics;
static SSL_SESSION *ticket;
static int server,udp,mode;
static char base[1024],cred[1024],address[64];
static uint64_t ns(clockid_t c){struct timespec t;clock_gettime(c,&t);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static int exists(const char *suffix){char p[1200];snprintf(p,sizeof p,"%s.%s",base,suffix);return access(p,F_OK)==0;}
static void mark(const char *suffix){char p[1200];snprintf(p,sizeof p,"%s.%s",base,suffix);FILE*f=fopen(p,"wx");if(!f)exit(33);fputs("ready\n",f);fclose(f);}
static void startmark(uint64_t stamp){char p[1200],tmp[1200];snprintf(p,sizeof p,"%s.t0",base);snprintf(tmp,sizeof tmp,"%s.t0.tmp",base);FILE*f=fopen(tmp,"wx");if(!f)exit(33);fprintf(f,"%llu\n",(unsigned long long)stamp);fclose(f);if(rename(tmp,p))exit(33);}
static uint64_t readstart(void){char p[1200];unsigned long long stamp=0;snprintf(p,sizeof p,"%s.t0",base);FILE*f=fopen(p,"r");if(f){if(fscanf(f,"%llu",&stamp)!=1)stamp=0;fclose(f);}return stamp;}
static int waitmark(const char *suffix,int seconds){uint64_t end=ns(CLOCK_MONOTONIC)+(uint64_t)seconds*1000000000;while(!exists(suffix)){if(ns(CLOCK_MONOTONIC)>end)return 0;poll(NULL,0,2);}return 1;}
static unsigned u16(const unsigned char*p){return ((unsigned)p[0]<<8)|p[1];}
static unsigned u24(const unsigned char*p){return ((unsigned)p[0]<<16)|((unsigned)p[1]<<8)|p[2];}

static int flag(const char*n){const char*v=getenv(n);return v&&atoi(v);}
static unsigned timer150(SSL*s,unsigned prev){Metrics*m=SSL_get_app_data(s);unsigned next=prev==0?150000:(prev>=30000000?60000000:prev*2);if(m){int n=m->timer_calls++;if(n<256){m->timer_ns[n]=ns(CLOCK_MONOTONIC);m->timer_prev[n]=prev;m->timer_next[n]=next;}}return next;}
static void hello_lengths(Metrics*m,const unsigned char*p,size_t len,size_t header){
 size_t q=34;if(len<35)return;unsigned n=p[q++];q+=n;if(q+2>len)return;n=u16(p+q);q+=2+n;if(q+1>len)return;n=p[q++];q+=n;if(q+2>len)return;unsigned ex=u16(p+q);q+=2;size_t end=q+ex;if(end>len)return;m->ch_total=len+header;
 while(q+4<=end){unsigned type=u16(p+q),sz=u16(p+q+2);q+=4;if(q+sz>end)return;const unsigned char*v=p+q;
  if(type==41&&sz>=4){unsigned ids=u16(v);size_t a=2,stop=2+ids;if(stop+2<=sz){while(a+6<=stop){unsigned z=u16(v+a);a+=2;if(a+z+4>stop)break;m->ch_psk_identity_count++;m->ch_ticket_bytes+=z;a+=z+4;}unsigned bv=u16(v+stop);m->ch_binders_vector=bv;size_t x=stop+2,bend=x+bv;if(bend<=sz)while(x<bend){unsigned z=v[x++];if(x+z>bend)break;m->ch_binder_bytes+=z;x+=z;}}}
  if(type==51&&sz>=2){m->ch_keyshare_ext=sz;size_t a=2,stop=2+u16(v);if(stop<=sz)while(a+4<=stop){unsigned z=u16(v+a+2);a+=4;if(a+z>stop)break;m->ch_keyshare_count++;m->ch_keyexchange_bytes+=z;a+=z;}}
  q+=sz;
 }
}
static int audit_gen(SSL*s,void*arg){(void)arg;Metrics*m=SSL_get_app_data(s);SSL_SESSION*se=SSL_get_session(s);if(m&&se){X509*x=SSL_SESSION_get0_peer(se);m->gen_calls++;m->gen_peer_present=x!=NULL;m->gen_peer_der=x?i2d_X509(x,NULL):0;m->gen_session_der=i2d_SSL_SESSION(se,NULL);m->gen_options=SSL_get_options(s);m->gen_early_data=SSL_get_max_early_data(s);void(*stage)(int)=dlsym(RTLD_DEFAULT,"follow_ticket_stage");if(stage)stage(1);}return 1;}

static const unsigned char hrr_random[32]={0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c};
static void msg(int wr,int version,int type,const void*buf,size_t n,SSL*s,void*arg){
 Metrics*m=SSL_get_app_data(s);const unsigned char*p=buf;size_t off=4,len;
 (void)version;(void)arg;if(!m)return;
 if(type==SSL3_RT_ALERT&&n>=2){m->alert=p[1];return;}
 if(type!=SSL3_RT_HANDSHAKE||n<4)return;
 unsigned mt=p[0];len=u24(p+1);
 if(udp){if(n<12)return;off=12;unsigned seq=u16(p+4),frag=u24(p+6),flen=u24(p+9);if(frag||flen!=len)return;
   if(seq<256){if(m->seen[wr][mt][seq])return;m->seen[wr][mt][seq]=1;}}
 if(n<off+len)return;
 m->logical[wr][mt]+=len+off;p+=off;
 if(mt==SSL3_MT_CLIENT_HELLO&&wr&&!m->ch_total)hello_lengths(m,p,len,off);
 if(mt==SSL3_MT_NEWSESSION_TICKET){m->tickets++;return;}
 if(mt==SSL3_MT_CERTIFICATE)m->cert++;
 if(mt==SSL3_MT_CERTIFICATE_VERIFY&&len>=2){m->cv++;m->sig=u16(p);}
 if(mt!=SSL3_MT_SERVER_HELLO||len<38)return;
 if(memcmp(p+2,hrr_random,32)==0){m->hrr++;return;}
 m->sh++;m->psk=m->share=m->group=0;
 size_t pos=34;unsigned sid=p[pos++];pos+=sid+3;if(pos+2>len)return;
 unsigned ex=u16(p+pos);pos+=2;size_t end=pos+ex;if(end>len)return;
 while(pos+4<=end){unsigned et=u16(p+pos),el=u16(p+pos+2);pos+=4;if(pos+el>end)return;
  if(et==TLSEXT_TYPE_psk&&el==2)m->psk=1;
  if(et==TLSEXT_TYPE_key_share&&el>=2){m->share=1;m->group=u16(p+pos);}
  pos+=el;}
}
static void wireevent(Metrics*m,int wr,size_t bytes){
 if(wr){m->tx+=bytes;if(udp)m->datagrams++;}else m->rx+=bytes;
 if(m->events<4096){int i=m->events++;m->event_ns[i]=ns(CLOCK_MONOTONIC);m->event_bytes[i]=bytes;m->event_dir[i]=wr;}else m->event_overflow++;
}
static long biocb(BIO*b,int op,const char*p,size_t len,int ai,long al,int ret,size_t*processed){
 Metrics*m=(Metrics*)BIO_get_callback_arg(b);(void)p;(void)len;(void)ai;(void)al;
 if(m&&(op&BIO_CB_RETURN)&&ret>0&&processed){int kind=op&~BIO_CB_RETURN;
  if(kind==BIO_CB_WRITE||kind==BIO_CB_READ)wireevent(m,kind==BIO_CB_WRITE,*processed);
  if(kind==BIO_CB_SENDMMSG||kind==BIO_CB_RECVMMSG){const BIO_MMSG_CB_ARGS*a=(const void*)p;for(size_t i=0;i<*processed;i++){const BIO_MSG*msg=(const void*)((const char*)a->msg+i*a->stride);wireevent(m,kind==BIO_CB_SENDMMSG,msg->data_len);}}}
 return ret;
}
static int newticket(SSL*s,SSL_SESSION*se){Metrics*m=SSL_get_app_data(s);const unsigned char*bytes=NULL;size_t n=0;SSL_SESSION_get0_ticket(se,&bytes,&n);if(m)m->ticket_bytes=n;if(SSL_SESSION_is_resumable(se)){SSL_SESSION_free(ticket);SSL_SESSION_up_ref(se);ticket=se;}return 0;}
static SSL_CTX*context(void){
 SSL_CTX*c=SSL_CTX_new(udp?DTLS_method():TLS_method());char p[1200];
 if(!c)return NULL;
 int v=udp?DTLS1_3_VERSION:TLS1_3_VERSION;
 if(!SSL_CTX_set_min_proto_version(c,v)||!SSL_CTX_set_max_proto_version(c,v)||!SSL_CTX_set1_groups_list(c,"MLKEM768")||!SSL_CTX_set1_sigalgs_list(c,"mldsa65"))goto fail;
 snprintf(p,sizeof p,"%s/%s.pem",cred,server?"server":"client");if(SSL_CTX_use_certificate_chain_file(c,p)!=1)goto fail;
 snprintf(p,sizeof p,"%s/%s.key",cred,server?"server":"client");if(SSL_CTX_use_PrivateKey_file(c,p,SSL_FILETYPE_PEM)!=1)goto fail;
 snprintf(p,sizeof p,"%s/ca.pem",cred);if(SSL_CTX_load_verify_locations(c,p,NULL)!=1)goto fail;
 SSL_CTX_set_verify(c,SSL_VERIFY_PEER|(server?SSL_VERIFY_FAIL_IF_NO_PEER_CERT:0),NULL);
 SSL_CTX_set_msg_callback(c,msg);SSL_CTX_set_max_early_data(c,0);
 SSL_CTX_set_session_cache_mode(c,server?SSL_SESS_CACHE_SERVER:SSL_SESS_CACHE_CLIENT);
 if(server){unsigned char id[]={7,1,3};if(!SSL_CTX_set_session_id_context(c,id,sizeof id))goto fail;}
 else SSL_CTX_sess_set_new_cb(c,newticket);
 if(server&&flag("FOLLOW_TICKET_DIAG"))SSL_CTX_set_session_ticket_cb(c,audit_gen,NULL,NULL);
 if(mode==2)SSL_CTX_set_options(c,SSL_OP_ALLOW_NO_DHE_KEX|SSL_OP_PREFER_NO_DHE_KEX);
 return c;
fail:SSL_CTX_free(c);return NULL;
}
static int drive(SSL*s,int fd,int action,uint64_t deadline){
 unsigned char byte=7;for(;;){int r=action==0?(server?SSL_accept(s):SSL_connect(s)):action==1?SSL_read(s,&byte,1):SSL_write(s,&byte,1);
  if(r>0)return 1;int e=SSL_get_error(s,r);if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE)return 0;
  if(ns(CLOCK_MONOTONIC)>deadline)return 0;
  int ms=10;if(udp){struct timeval tv;int inf=1;if(!SSL_handle_events(s))return 0;if(SSL_get_event_timeout(s,&tv,&inf)&&!inf){long x=tv.tv_sec*1000+tv.tv_usec/1000; if(x<ms)ms=x<1?1:(int)x;}}
  struct pollfd pp={fd,e==SSL_ERROR_WANT_WRITE?POLLOUT:POLLIN,0};poll(&pp,1,ms);
 }
}
static void out(Metrics*m,const char*suffix,SSL*s){
 char p[1200];snprintf(p,sizeof p,"%s.%s.json",base,suffix);FILE*f=fopen(p,"wx");if(!f)exit(34);
 const char*group=s?SSL_group_to_name(s,SSL_get_negotiated_group(s)):NULL;
 unsigned long err=ERR_peek_last_error();const char*reason=err?ERR_reason_error_string(err):NULL;
 /* Error reason is a fixed library string, never an argument/payload. */
 fprintf(f,"{\"ok\":%d,\"server\":%d,\"udp\":%d,\"mode\":%d,\"t0_ns\":%llu,\"connect_before_ns\":%llu,\"connect_after_ns\":%llu,\"done_ns\":%llu,\"cpu_ns\":%llu,\"sent_bytes\":%llu,\"received_bytes\":%llu,\"sent_datagrams\":%llu,\"reused\":%d,\"version_number\":%d,\"version\":\"%s\",\"group\":\"%s\",\"final_sh\":%d,\"final_sh_psk\":%d,\"final_sh_keyshare\":%d,\"final_sh_group_code\":%d,\"hrr\":%d,\"certificate_messages\":%d,\"certificate_verify_messages\":%d,\"signature_code\":%d,\"verify_result\":%d,\"tickets\":%d,\"alert_code\":%d,\"error_code\":%lu,\"error_reason\":\"%s\",\"runtime\":\"%s\",\"logical\":{",
 m->ok,server,udp,mode,(unsigned long long)m->t0,(unsigned long long)m->cb,(unsigned long long)m->ce,(unsigned long long)m->done,(unsigned long long)(m->cpu1-m->cpu0),(unsigned long long)m->tx,(unsigned long long)m->rx,(unsigned long long)m->datagrams,m->reused,m->version,s?SSL_get_version(s):"",group?group:"",m->sh,m->psk,m->share,m->group,m->hrr,m->cert,m->cv,m->sig,m->verify,m->tickets,m->alert,err,reason?reason:"",OpenSSL_version(OPENSSL_VERSION));
 fprintf(f,"\"mtu_rc\":%d,\"no_query_mtu\":%d,\"timer_calls\":%d,\"ch_total\":%u,\"ch_psk_identities\":%u,\"ch_ticket_bytes\":%u,\"ch_binders_vector_bytes\":%u,\"ch_binder_payload_bytes\":%u,\"ch_keyshare_extension_bytes\":%u,\"ch_keyexchange_bytes\":%u,\"ch_keyshare_entries\":%u,\"received_ticket_bytes\":%u,\"ticket_gen_calls\":%u,\"ticket_gen_peer_present\":%u,\"ticket_gen_peer_der_bytes\":%u,\"ticket_gen_session_der_bytes\":%u,\"ticket_gen_no_ticket_option\":%d,\"ticket_gen_max_early_data\":%u,\"timer_events\":[",m->mtu_rc,m->no_query,m->timer_calls,m->ch_total,m->ch_psk_identity_count,m->ch_ticket_bytes,m->ch_binders_vector,m->ch_binder_bytes,m->ch_keyshare_ext,m->ch_keyexchange_bytes,m->ch_keyshare_count,m->ticket_bytes,m->gen_calls,m->gen_peer_present,m->gen_peer_der,m->gen_session_der,(m->gen_options&SSL_OP_NO_TICKET)!=0,m->gen_early_data);
 for(int i=0;i<m->timer_calls&&i<256;i++)fprintf(f,"%s[%llu,%u,%u]",i?",":"",(unsigned long long)m->timer_ns[i],m->timer_prev[i],m->timer_next[i]);fprintf(f,"],");
 int sep=0;for(int d=0;d<2;d++)for(int i=0;i<256;i++)if(m->logical[d][i]){fprintf(f,"%s\"%s_%d\":%llu",sep++?",":"",d?"sent":"received",i,(unsigned long long)m->logical[d][i]);}
 fprintf(f,"},\"harness_revision\":6,\"cipher\":\"%s\",\"recorded_ns\":%llu,\"wire_event_overflow\":%d,\"wire_events\":[",s?SSL_get_cipher_name(s):"",(unsigned long long)ns(CLOCK_MONOTONIC),m->event_overflow);
 for(int i=0;i<m->events;i++)fprintf(f,"%s[%llu,%d,%llu]",i?",":"",(unsigned long long)m->event_ns[i],m->event_dir[i],(unsigned long long)m->event_bytes[i]);fputs("]}\n",f);fclose(f);
}
int main(int argc,char**argv){
 if(argc!=8){fprintf(stderr,"role tls/dtls full/dhe/ke address port credential-dir control-base\n");return 2;}
 signal(SIGPIPE,SIG_IGN);server=strcmp(argv[1],"server")==0;udp=strcmp(argv[2],"dtls")==0;mode=!strcmp(argv[3],"full")?0:!strcmp(argv[3],"dhe")?1:2;
 snprintf(address,sizeof address,"%s",argv[4]);int port=atoi(argv[5]);snprintf(cred,sizeof cred,"%s",argv[6]);snprintf(base,sizeof base,"%s",argv[7]);
 SSL_CTX*ctx=context();if(!ctx){ERR_print_errors_fp(stderr);return 3;}
 int listenfd=-1;
 if(server){listenfd=socket(AF_INET,udp?SOCK_DGRAM:SOCK_STREAM,0);int on=1;setsockopt(listenfd,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(udp&&mode?port+1:port)};inet_pton(AF_INET,address,&a.sin_addr);if(bind(listenfd,(void*)&a,sizeof a)<0)return 4;if(!udp&&listen(listenfd,2)<0)return 4;fcntl(listenfd,F_SETFL,O_NONBLOCK);mark("ready");}
 for(int phase=mode?0:1;phase<2;phase++){
  Metrics*m=calloc(1,sizeof *m);SSL*s=NULL;int fd=-1;uint64_t deadline;
  if(phase==1){
    if(server&&udp&&mode){
      /* Use a clean UDP socket/port for the measured connection while retaining
       * this process and SSL_CTX (including its ticket keys). Old ticket ACKs
       * cannot select a stale peer on the measured single-peer DTLS object. */
      close(listenfd);listenfd=socket(AF_INET,SOCK_DGRAM,0);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)};inet_pton(AF_INET,address,&a.sin_addr);
      if(bind(listenfd,(void*)&a,sizeof a)<0)return 4;fcntl(listenfd,F_SETFL,O_NONBLOCK);
    }
    if(!server)mark("prepared");else mark("prepared_r");if(!waitmark("go",120))return 5;
  }
  m->cpu0=ns(CLOCK_PROCESS_CPUTIME_ID);m->t0=ns(CLOCK_MONOTONIC);deadline=m->t0+20000000000ULL;
  if(phase==1){if(!server)startmark(m->t0);else{if(!waitmark("t0",5))goto finished;uint64_t peer_t0=readstart();if(!peer_t0)goto finished;deadline=peer_t0+20000000000ULL;}}
  SSL_CTX_set_num_tickets(ctx,phase==0?1:0);
  if(server&&!udp){while((fd=accept(listenfd,NULL,NULL))<0){if(ns(CLOCK_MONOTONIC)>deadline)break;struct pollfd pp={listenfd,POLLIN,0};poll(&pp,1,10);}}
  else if(server)fd=listenfd;
  else {fd=socket(AF_INET,udp?SOCK_DGRAM:SOCK_STREAM,0);m->cb=ns(CLOCK_MONOTONIC);fcntl(fd,F_SETFL,O_NONBLOCK);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(udp&&phase==0?port+1:port)};inet_pton(AF_INET,address,&a.sin_addr);
    int cr=connect(fd,(void*)&a,sizeof a);if(cr<0&&errno==EINPROGRESS){struct pollfd pp={fd,POLLOUT,0};poll(&pp,1,19000);int e=0;socklen_t z=sizeof e;getsockopt(fd,SOL_SOCKET,SO_ERROR,&e,&z);if(e){close(fd);fd=-1;}}
    m->ce=ns(CLOCK_MONOTONIC);}
  if(fd<0)goto finished;fcntl(fd,F_SETFL,O_NONBLOCK);
  s=SSL_new(ctx);if(!s)goto finished;SSL_set_app_data(s,m);
  if(!server){if(!SSL_set1_host(s,"major7-server"))goto finished;if(phase==1&&mode){if(!ticket||!SSL_SESSION_is_resumable(ticket)||!SSL_set_session(s,ticket))goto finished;}}
  BIO*b=udp?BIO_new_dgram(fd,BIO_NOCLOSE):BIO_new_socket(fd,BIO_NOCLOSE);if(!b)goto finished;
  if(udp&&!server){struct sockaddr_in peer={.sin_family=AF_INET,.sin_port=htons(phase==0?port+1:port)};inet_pton(AF_INET,address,&peer.sin_addr);BIO_ctrl(b,BIO_CTRL_DGRAM_SET_CONNECTED,0,&peer);}
  BIO_set_callback_ex(b,biocb);BIO_set_callback_arg(b,(char*)m);SSL_set_bio(s,b,b);if(udp){if(flag("FOLLOW_EXPLICIT_MTU"))SSL_set_options(s,SSL_OP_NO_QUERY_MTU);m->no_query=(SSL_get_options(s)&SSL_OP_NO_QUERY_MTU)!=0;m->mtu_rc=(int)DTLS_set_link_mtu(s,1500);if(flag("FOLLOW_EXPLICIT_MTU")&&m->mtu_rc!=1)goto finished;if(flag("FOLLOW_TIMER150"))DTLS_set_timer_cb(s,timer150);}
  if(!drive(s,fd,0,deadline))goto finished;
  m->done=ns(CLOCK_MONOTONIC);m->cpu1=ns(CLOCK_PROCESS_CPUTIME_ID);m->ok=1;m->reused=SSL_session_reused(s);m->verify=(int)SSL_get_verify_result(s);m->version=SSL_version(s);
  if(!m->reused){X509*peer=SSL_get1_peer_certificate(s);if(!peer||X509_check_host(peer,server?"major7-client":"major7-server",0,0,NULL)!=1)m->ok=0;X509_free(peer);}
  if(phase==0){
   if(server){
    if(!drive(s,fd,1,deadline)||!drive(s,fd,2,deadline))m->ok=0;
    /* Ticket preparation is outside measurement. Do not close its UDP socket
     * before the client processes the ticket and its application barrier. */
    while(udp&&m->ok&&!exists("ticket_ready")&&ns(CLOCK_MONOTONIC)<deadline){
      if(!SSL_handle_events(s))break;unsigned char scratch;size_t count=0;
      int rr=SSL_read_ex(s,&scratch,1,&count);if(rr<=0){int e=SSL_get_error(s,rr);if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE)break;}
      struct pollfd pp={fd,POLLIN,0};poll(&pp,1,1);
    }
    if(udp&&!exists("ticket_ready"))m->ok=0;
   }
   else {if(!drive(s,fd,2,deadline)||!drive(s,fd,1,deadline)||!ticket||!SSL_SESSION_is_resumable(ticket))m->ok=0;if(m->ok)mark("ticket_ready");}
  }
finished:
  if(!m->cpu1)m->cpu1=ns(CLOCK_PROCESS_CPUTIME_ID);
  if(phase==1&&udp){
    out(m,server?"r.handshake":"i.handshake",s);
    /* Remain available for the other peer's Finished ACK/retransmission.
     * The controller releases both only after both complete or the deadline.
     * No application data or new tickets are sent in the measured phase. */
    while(s&&m->ok&&!exists("release")&&ns(CLOCK_MONOTONIC)<deadline){
      if(!SSL_handle_events(s))break;
      unsigned char scratch;size_t count=0;int rr=SSL_read_ex(s,&scratch,1,&count);
      if(rr<=0){int e=SSL_get_error(s,rr);if(e!=SSL_ERROR_WANT_READ&&e!=SSL_ERROR_WANT_WRITE)break;}
      struct pollfd pp={fd,POLLIN,0};poll(&pp,1,1);
    }
  }
  out(m,phase==0?(server?"mint_r":"mint_i"):(server?"r":"i"),s);
  int ok=m->ok;
  if(s){SSL_set_shutdown(s,SSL_SENT_SHUTDOWN|SSL_RECEIVED_SHUTDOWN);SSL_free(s);}if(fd>=0&&(!server||!udp))close(fd);free(m);
  if(!ok){SSL_CTX_free(ctx);return 6;}
 }
 SSL_SESSION_free(ticket);SSL_CTX_free(ctx);if(listenfd>=0)close(listenfd);return 0;
}

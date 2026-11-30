/* Bounded serial line editor. History is memory-only and never crosses exec. */
static char history[4][512];static int history_count;
static const char completion[]="help\0echo\0cat\0put\0append\0run\0exec\0exit\0pwd\0cd\0ls\0mkdir\0rm\0rmdir\0mv\0jobs\0fg\0bg\0wait\0kill\0status\0true\0false\0sleep\0";
static void remember(const char *s){
    if(!*s||*s==' '||*s=='\t')return;
    for(const char *p=s;*p;p++)if(*p=='='||prefix(p,"passwd")||prefix(p,"secret")||prefix(p,"token"))return;
    if(history_count&&el_equal(history[history_count-1],s))return;
    if(history_count==4){el_memmove(history,history+1,3*512);history_count--;}
    el_memcpy(history[history_count++],s,el_strlen(s)+1);
}
static __attribute__((noinline)) int key_byte(void){char c;el_u64 until=el_ticks()+3;for(;;){el_i64 r=el_read(input_handle,&c,1);if(r==1)return (unsigned char)c;if(r!=-EL_AGAIN||el_ticks()>=until)return 0;el_sleep_until(el_ticks()+1);}}
static el_i64 read_line(char line[512],el_u64 *length){
    el_u64 n=*length,cursor=n;int selected=history_count,overflow=0;char draft[512];el_memcpy(draft,line,n);draft[n]=0;
    for(;;){char c;el_i64 r=el_read_wait(input_handle,&c,1);if(r==-EL_INTR)continue;if(r<=0)return r;if(c=='\r')continue;if(c=='\n'){line[n]=0;*length=n;return overflow?-7:1;}
        if(c==27){if(key_byte()!='[')continue;int k=key_byte();
            if((k=='A'||k=='B')&&!*length){if(selected==history_count){line[n]=0;el_memcpy(draft,line,n+1);}if(k=='A'&&selected)selected--;if(k=='B'&&selected<history_count)selected++;const char *s=selected==history_count?draft:history[selected];n=el_strlen(s);el_memcpy(line,s,n+1);cursor=n;}
            if(k=='D'&&cursor){do{cursor--;}while(cursor&&((unsigned char)line[cursor]&192)==128);}
            if(k=='C'&&cursor<n){do{cursor++;}while(cursor<n&&((unsigned char)line[cursor]&192)==128);}
            if(k=='H')cursor=0;if(k=='F')cursor=n;
            if(k=='3'&&key_byte()=='~'&&cursor<n){el_u64 end=cursor+1;while(end<n&&((unsigned char)line[end]&192)==128)end++;el_memmove(line+cursor,line+end,n-end);n-=end-cursor;}continue;
        }
        if(c==1){cursor=0;continue;}if(c==5){cursor=n;continue;}if(c==11){n=cursor;continue;}if(c==21){el_memmove(line,line+cursor,n-cursor);n-=cursor;cursor=0;continue;}
        if(c==8||c==127){if(cursor){el_u64 end=cursor;do{cursor--;}while(cursor&&((unsigned char)line[cursor]&192)==128);el_memmove(line+cursor,line+end,n-end);n-=end-cursor;}continue;}
        if(c=='\t'){if(cursor!=n)continue;line[n]=0;const char *found=0;for(const char *p=completion;*p;p+=el_strlen(p)+1)if(prefix(p,line)){if(found){found=0;break;}found=p;}if(found){n=el_strlen(found);el_memcpy(line,found,n);line[n++]=' ';cursor=n;}continue;}
        if((unsigned char)c<32)continue;if(n==511){overflow=1;continue;}el_memmove(line+cursor+1,line+cursor,n-cursor);line[cursor++]=c;n++;
    }
}

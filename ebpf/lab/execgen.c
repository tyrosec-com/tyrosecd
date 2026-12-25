// Last-Generator: ~RATE exec/s fuer SECS Sekunden (fork+execve /bin/true), RATE=0 -> maximal.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <sys/wait.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
int main(int c,char**v){
  double rate=c>1?atof(v[1]):1000, secs=c>2?atof(v[2]):5; int par=c>3?atoi(v[3]):4;
  long n=0; double t0=now(); int run=0;
  while(now()-t0<secs){
    if(rate>0 && n>(now()-t0)*rate){usleep(200);continue;}
    if(run>=par){wait(NULL);run--;}
    pid_t p=fork(); if(!p){execl("/bin/true","true","-x","argument-eins",(char*)0);_exit(127);} 
    run++; n++;
  }
  while(run-->0)wait(NULL);
  printf("execgen: %ld exec in %.1fs = %.0f/s\n",n,now()-t0,n/(now()-t0));return 0;}

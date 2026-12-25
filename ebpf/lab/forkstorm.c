// Fork/exit storm without exec (review M3): P children each do vfork + _exit in a loop for SECS seconds.
// An unprivileged user can do this; the sensors must neither lose exec events nor switch themselves off because of it.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <sys/wait.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
int main(int c,char**v){
  double secs=c>1?atof(v[1]):5; int par=c>2?atoi(v[2]):4; long total=0;
  for(int i=0;i<par;i++){
    if(!fork()){ long n=0; double t0=now(); while(now()-t0<secs){ pid_t p=vfork(); if(!p)_exit(0); waitpid(p,NULL,0); n++; } printf("%ld\n",n); _exit(0);} }
  while(wait(NULL)>0);
  (void)total; return 0;}

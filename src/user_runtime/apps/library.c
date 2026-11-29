extern long second_step(long);
long shared_value=31;
__thread long library_tls=23;
long library_step(long n) {return shared_value+library_tls+second_step(n)-7;}

extern long second_step(long);
long shared_value=31;
__thread long library_tls=23;
long library_step_legacy(long n) {return n+101;}
long library_step_current(long n) {return shared_value+library_tls+second_step(n)-7;}
__asm__(".symver library_step_legacy,library_step@ELARA_1");
__asm__(".symver library_step_current,library_step@@ELARA_2");

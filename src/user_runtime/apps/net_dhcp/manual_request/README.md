# 普通控制台的手工配置期望客户端（开发中）

父目录mod.c在EL_MANUAL_REQUEST_CLI profile包含，复用完整解析和有界整行formatter，不包含直连op15命令。默认发行用此profile，原直连profile和验收保留；状态以[网络账本](../../../../../docs/network.md)为准。

程序语法：run /bin/netcfg manual apply ADDRESS/PREFIX [dns=IP|-] [dns2=IP|-] [route=SLOT,NET/PREFIX,VIA|-,METRIC]...，以及manual clear和manual status。

apply/clear完整解析后才写原受保护/data/netd.manual。Saved须sync和close，仅desired saved而非Applied。sync Again只重试同writer的sync。原tick+6000绝对截止不延长；控制后重核，早醒/停滞/倒退/中断终止。未确认可能已可见，不承诺回滚；close失败交原进程退出清退。输出失败23不重写。status只读desired，不调用op15/DHCP/query，不伪造活动状态；Missing、Corrupt65、Wait75、I/O78与中断130分别处理。

native_tests.c只模拟raw syscall，命令为tools/network/manual_config_request_cli_acceptance.py --out-dir target/network-manual-apply/<新目录>。cli-r5为2590检查、5指定对照、ELF15144字节，不冒充正式来宾矩阵。

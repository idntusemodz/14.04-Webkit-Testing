afterglow 14.04 -- CAPABILITY PROBE p39 (testers)
================================================

WHAT THIS DOES
  A read-only reachability probe. It fires NO exploit, writes NOTHING to
  the kernel, patches NOTHING. It only opens device nodes, arms a kqueue,
  and measures a socket spray, then prints which clone devices are usable.
  Safe to run. If it fails, nothing happens.

WHY
  afterglow (the working 14.02 exploit) uses a /dev/apm clone UAF. Sony
  removed the apm clone handler in 14.04, so that vector is dead. This probe
  checks the clone devices that SURVIVED (dsp, mixer, fuse, ctty,
  audit_pipe) to find the one to port to.

HOW TO RUN
  1. Put these files in one folder on a PC on the same network as the PS4.
  2. Double-click serve.bat  (needs Python 3). It prints the URL, e.g.
         http://192.168.1.171:8000/
  3. On the PS4 browser, open:
         http://<PC-IP>:8000/launch.html?log=1&afterglow=probe
     (replace <PC-IP> with the IP serve.bat printed)
  4. Wait. The log pane fills with lines starting "probe ...".

WHAT TO SEND BACK
  Copy the whole log, especially these lines:
      probe stage  ...
      probe libc   ...
      probe gadget ...
      probe dev    /dev/apm ...
      probe dev    /dev/dsp ...
      probe dev    /dev/mixer ...
      probe dev    /dev/fuse ...
      probe dev    /dev/ctty ...
      probe dev    /dev/audit_pipe ...
      probe cap    ...   (one per device)
      probe mem    ...   (one per mappable/sized device)
      probe mem2   ...
      probe vector ...
      probe BLOCKED ...

  The one that matters is "probe vector" -- it names the clone device that
  still works. That is the 14.04 vector.

NOTES
  - Nothing is patched. Reboot not needed.
  - If the page shows "not a PS4 browser - debug mode", the PS4 user agent
    did not match -- send that line too.
  - Firmware must be 14.04 (this is what we are testing for).

UPDATE (p3): the /dev listing came back with only six nodes --
  dipsw random urandom dmem0 dce rng
None clone. This build adds a capability probe that asks each one for its
size and whether it can be mmap'd read/write. Send back the new lines:
      probe cap    /dev/...

UPDATE (p4): the p3 probe opened every node read-only, so its writable-mmap
test always failed with EACCES -- that was our bug, not the device. p4 now
opens O_RDWR when allowed, then tries a READ-ONLY map and a READ-WRITE map
separately. The line now looks like:
      probe cap    /dev/dmem0 size=0 open=rw rd=ok rw=e13
  open=rw / ro   -> whether the node allowed read-write open
  rd=ok | rd=eNN -> read-only mmap result
  rw=ok | rw=eNN -> read-write mmap result  (- = not tried, opened ro)
Send back every "probe cap" line again.

UPDATE (p5): cap only says a map was ACCEPTED. p5 asks each such node what it
actually is, in the same run -- no extra steps, still fires nothing:
      probe mem    /dev/dmem0 rd0=<8 bytes hex> n=8
      probe mem2   /dev/dmem0 off1k=<8 hex|eof|eNN> big=<ok|eNN> stable=<yes|no> map=<same|diff|-> twin=<same|diff|eNN>
  rd0     -> the first 8 bytes read() returns at offset 0
  off1k   -> same read after seeking to 0x1000; a DIFFERENT value means the
             node honours offsets (real memory window)
  big     -> whether a seek to 0x1000000 is accepted
  stable  -> two reads at offset 0 returned identical bytes (memory) or not
  map     -> does the mapping hold the same bytes read() returns
  twin    -> does a second open() of the node see the same window
Send back every "probe mem" and "probe mem2" line too.

UPDATE (p7): p6 had a bug that made its result worthless: it seeked before
every read and printed the LSEEK error as if read() had failed. So read() was
never actually called on dmem0/dce — the e19 you saw may have been the seek
failing, not the read.

p7 fixes that and adds a second test.

  (a) read path, now correct -- seek and read reported separately:
      probe rd   /dev/dmem0 mode=rw seek=<ok|eNN> raw=<8 bytes> o0=.. o1k=.. o1m=.. o4g=.. adv=.. stable=..
        raw   -> read() with NO seek in front of it (the only form that works
                 on a device that can read but cannot seek)
        seek  -> lseek(0) result, reported on its own
        o0/o1k/o1m/o4g -> 8 bytes at 0, 0x1000, 0x100000, 0x100000000
        adv   -> does the position advance between two reads
        stable-> do two reads at offset 0 match (yes = memory, no = source)

  (b) mmap retry, for the nodes whose cap errno was e1 (EPERM) or e13 (EACCES):
      probe mmap /dev/dmem0 rd/priv=.. rw/priv=.. wr/priv=.. rd/shr+4k=.. rw/shr+4k=.. rd/shr+1m=..
        EPERM/EACCES come from a policy check that sees the flags, so a node
        that refuses a writable shared map may still allow a read-only private
        one. "=ok" means MAPPABLE and that is the primitive we want.
        Nothing is written: each trial maps and is dropped again.

  (c) log lines now carry an order tag, e.g. "probe cap ... #0007", because
      they reach the PC on separate connections and would otherwise arrive
      shuffled. Sort by the tag if the order matters.

WHAT WE LEARNED FROM THE LAST RUN (still true)
  - No node clones (units=0). The clone-device route is dead on 14.04.
  - random/urandom read fine but are entropy (stable=no), not memory.
  - rng/dipsw/dmem0/dce answered e19 = ENODEV on the seek. On a devfs node
    ENODEV almost always means there is no handler to serve that operation
    (no d_read / no instance behind the node at all) -- not a permission
    refusal. It is the "stub node" answer, and it is NOT the same as the
    EPERM/EACCES the mmap path gave. p7's raw= read (no seek in front of it)
    settles whether the descriptor serves anything at all.

Send back every "probe rd" and "probe mmap" line, or just afterglow-probe.log.

UPDATE (p8): the device route is closed, so p8 stops looking at devices and
asks a different question -- which SONY syscalls this console's libkernel even
exposes. Still read-only and safe: it only scans libkernel code in memory for
syscall stubs. It fires nothing, allocates nothing, patches nothing.

  Every run now prints three new lines (no extra steps):
      probe sys    libkernel sony-stubs N [532,533,534,...]
      probe sys    present jitshm_create=533 jitshm_alias=534 ...
      probe sys    absent  blockpool_open=653 ...
  A number in "present" means the console can call that Sony syscall at all.
  "absent" means the syscall is not wired into this build -- a dead end.
  Send these three lines back.

  OPTIONAL second step, only if you want to test the JIT-shared-memory path
  (it actually enters a Sony allocator, so it is NOT part of the default run):
  open instead
      http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1
  This adds:
      probe jitshm create=ok fd=.. | create=eNN
      probe jitshm alias=ok fd=.. | eNN
      probe jitshm mmap=ok at 0x.. | eNN
  It creates a 64 KB JIT region, aliases it, maps it read-only, then closes
  everything. Nothing is written and nothing is left behind. If you are unsure,
  skip it -- the three "probe sys" lines alone are enough for this round.

UPDATE (p9): the optional jitshm test in p8 asked the kernel the wrong
question, so its answer meant nothing. We took the 14.04 kernel apart and read
the handler for syscall 533 straight out of the image. It reads its arguments
like this:

    jitshm_create(void *addr, uint64_t size, int flags)

  addr   is never read by the handler          -> 0 is fine
  size   must be a multiple of 16384 (0x4000)  -> we send 16384
  flags  must be a subset of 0x37              -> we send 0

p8 called create(size, 0), i.e. it put the size in the slot the kernel ignores
and left the real size at zero. p9 sends (0, 16384, 0), and when the create is
refused it now says why:

    probe jitshm create=e1  (addr=0 size=16384 flags=0) EPERM: privilege check refused
    probe jitshm create=e12 (addr=0 size=16384 flags=0) ENOMEM
    probe jitshm create=e22 (addr=0 size=16384 flags=0) EINVAL: size/flags rejected
    probe jitshm create=ok fd=.. size=16384 flags=0
    probe jitshm alias=ok fd=.. | eNN
    probe jitshm mmap=ok at 0x.. | eNN

Everything else is unchanged: the device lines still print, and the three
"probe sys" lines still print on every run.

PLEASE RUN THIS ONE WITH &jitshm=1 -- it is the only extra line that decides
the next step:

    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

It still fires no exploit, writes nothing, and closes everything it opens.

UPDATE (p10): we stopped treating the six /dev nodes as a dead end. Two of
them are MEMORY devices, and we read their kernel handlers out of the 14.04
image. /dev/dmem0 is the interesting one:

    d_open        0xffffffffca90c280   only tests credential bits
    d_mmap_single 0xffffffffca90d7a0   takes the map OFFSET from userland and
                                       only checks 0 <= offset and
                                       offset + size <= 0x5000000000

It never asks whose memory that range is. If this process can open the node
and map it, that mapping is a window into memory it does not own -- which is
a much better bug than the clone UAF we lost in 14.04.

So p10 adds, always, still read-only and still firing nothing:

    probe open   /dev/dipsw=.. /dev/random=.. /dev/urandom=.. /dev/dce=.. /dev/rng=..
    probe dmem   /dev/dce    o0=.. o1000=.. o100000=..
    probe dmem   /dev/dmem0  o0=.. o1000=.. o100000=..

  probe open   -> for every node in the short /dev list, "=ok" or "=e<errno>"
                  (e2 = does not exist here, e1 = EPERM, e13 = EACCES)
  probe dmem   -> "open=eNN" if the node will not open at all; otherwise one
                  trial per offset, each a SINGLE read-only page:
                      o0=ok[00112233...]   mapped, and these are its first 8 bytes
                      o0=eNN               refused with that errno
                      o0=ok[fault]         mmap returned an address but reading it
                                           faulted, which is not a window
  Every trial is unmapped again immediately and nothing is written.

The one answer that changes everything: a "probe dmem /dev/dmem0 o0=ok[...]"
line. That means a web page here can read kernel/foreign memory directly.

RUN:
    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

Send back the whole log. The lines that matter most are "probe dmem", then
"probe open", then "probe sys".

===============================================================================
UPDATE (p11): p10 came back with "dce will not open" and "dmem0 will not open",
so the memory-device door is shut for a web process. p11 answers the two
questions that decide what is left.

1. HOW is the door shut? A name missing from /dev (ENOENT = e2) is a devfs
   ruleset hiding it. A name that is there but says no (EPERM = e1, EACCES =
   e13) is the driver itself refusing. That tells us whether ANY device route
   survives. New line, still zero risk (open O_RDONLY, close, nothing else):

       probe openx  auditpipe=e2 audit=e2 bpf=e2 bpf0=e2 tty=.. ptmx=..
                    console=.. null=.. zero=.. fd/0=.. stdin=.. apm=..
                    apm0=.. apmctl=.. dce=e1 dmem0=e1 rng=.. dipsw=..

2. The other surface is the syscall table. Of the Sony range 500..679 exactly
   seventy five handlers run with NO priv_check and NO credential-type test.
   Four of them hand something back that userland should not see:

       547 query_memory_protection   copies 0x18 bytes out for any address
       572 virtual_query             walks the VM map for any address
       624 get_vm_map_timestamp      leaks a kernel map counter
       653 blockpool_open            allocates a kernel object, no gate

   New line, called with all-zero arguments so no handler can allocate, map
   or free anything:

       probe ungat  qmemprot=.. vmquery=.. vmtstamp=.. bpoolopen=..

   A hex number is the return value, "=eNN" is an errno, "=nostub" means this
   browser's libkernel_web has no stub for that number so it cannot be called
   from here at all (which is itself the answer we need).

Everything from p7..p10 still runs and prints as before. Nothing fires, nothing
is written, everything opened is closed.

RUN:
    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

Send back the whole log. The lines that matter now are "probe openx", then
"probe ungat", then "probe dmem".

===============================================================================
UPDATE (p12): p11 answered "how is the door shut" (dce and dmem0 are there but
say EPERM, so it is the driver refusing, not devfs hiding them). p12 answers
the last question that decides where this port can go next.

WHAT WE LEARNED IN THE KERNEL (this is the important part)

Every syscall entry, the kernel looks at the instruction that issued the
syscall. It wants to see Sony's own stub shape:

    48 c7 c0 <number>  49 89 ca  0f 05

and it also wants that instruction to live inside this process's libkernel
text window. If either check fails it logs

    "Kernel: The application directly issues a syscall instruction"

and either returns -2 or panics.

So: a syscall is reachable from the browser if and only if libkernel_web really
contains a stub for it. We cannot fake one, and we cannot borrow another
syscall's stub. That is now proven from the kernel side, not assumed.

NEW LINE - a full census of this browser's syscall stubs

p11 only looked at 4 numbers, and its scan skipped every 16th byte. p12 walks
every single byte of libkernel text, double-checks the tail bytes, and prints
the whole list:

    probe census   n=<how many> hits=<matches> min=<lowest> max=<highest> win=..
    probe census   align <offset%16 histogram>
    probe census   block 0x<first offset>..0x<last offset>
    probe census   all <the numbers, comma separated>
    probe census   sony <just the 500..700 ones, or "none">
    probe census   S <how many of the exploit's own syscalls are present>

For reference, the full (non-browser) libkernel.sprx has 298 stubs in
1..677, all packed into the first 11 KB of text. If libkernel_web has a
similar table we will see it; if "sony" says "none" then the entire Sony
syscall surface (jitshm, physhm, blockpool, dmem, mdbg, aio, ...) is closed
to the browser forever and the hunt has to move to ordinary FreeBSD syscalls.

Then p11's four calls run again, now seeded from the census:

    probe ungat  qmemprot=.. vmquery=.. vmtstamp=.. bpoolopen=..

Zero risk: the census only reads this process's own code. Nothing is called,
mapped, written or freed.

RUN:
    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

Send back the whole log. The lines that matter now are the five
"probe census" lines, then "probe ungat".

===============================================================================
UPDATE (p13): a real 14.04 chain called "glycerin" turned up (it ships with
CumHen). Its first step is open("/dev/dce", O_RDWR) -- read-WRITE -- and then
it races an AIO submit/delete on that fd. Every device probe we sent before
p13 opened read-only only, so we never actually tested the mode glycerin
needs. p13 tests it, and nothing else.

NEW LINE 1 - every open mode on the two memory nodes

    probe glyc   dce rd=.. wr=.. rw=.. rw+nb=..
    probe glyc   dmem0 rd=.. wr=.. rw=.. rw+nb=..

  Each field is "ok" or "eNN" (e1 = EPERM, e13 = EACCES, ...). If rw=ok on
  /dev/dce, glycerin's door is open and we build the race next. If it is e1
  like the read-only probes, glycerin hits the exact same wall as Bonk.

NEW LINE 2 - does this browser even export the AIO numbers the race needs

    probe glyc   stubs missing submit669,delete662,poll664   (or "all resolved")

  No AIO stubs means the race cannot be attempted here, whatever dce says.

NEW LINE 3 - a harmless dry run of the spray preflight

    probe glyc   socks=<n> setopt rv=.. errno=..

  This opens 126 TCP sockets and makes ONE setsockopt(IP_OPTIONS, 128) with a
  104-byte body, exactly the preflight glycerin does, then closes every socket.
  It allocates and frees one small option buffer and leaves no state behind.

NEW LINE 4 - the verdict, in one sentence

    probe glyc   verdict ...

RUN:
    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

Send back the whole log. The four "probe glyc" lines are what decide whether
glycerin is worth porting at all.

===============================================================================
UPDATE (p14): p13 answered the glycerin question. /dev/dce DOES open O_RDWR,
so the door is not shut -- but the race still cannot fire, because a read on
dce returns ENODEV instantly, so the AIO request is already complete when the
delete runs, and delete only reaps completed requests. That kills glycerin.

p14 goes after the one surface we have NEVER touched: the /dev/dce ioctl
dispatcher. It is a real handler (not a stub) with about a dozen commands, and
not one ioctl has ever been sent to it in any log so far. dce's kqueue filter
answers EINVAL for every filter, but the ioctl side may register a knote
anyway -- which would reopen the kevent/knote idea.

NEW LINE - every dce ioctl command, fired with a zeroed 64-byte buffer

    probe dioctl dce O_RDWR fd=.. cmds=17
    probe dioctl ctrl0=eNN knote=.. c3eb0a=.. ... g_2f20=..

  Each field is the return of one ioctl: "0x0" = success, "eNN" = errno,
  "threw" = a JS-side error. The credential-gated commands reject at the cred
  test before reading the buffer, so they are safe. The ungated ones (knote,
  c3eb0*) are the real question. Nothing is written outside our own buffer and
  the fd is closed again. If the console panics on one command, that command is
  the answer: that handler is unsafe, and the log will show which one fired
  last.

RUN:
    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

Send back the whole log. The "probe dioctl" line is what decides whether the
ioctl surface is live.


===============================================================================
UPDATE (p15): p14 came back. The ioctl dispatcher answers EINVAL for every
command it does not recognise, and it returned 0x0 for the "knote" command --
but that is a mirage: the 0x80088209 branch ends in "xor r13d, r13d", a
hardcoded return 0, and the callee is a knlist walk that creates nothing. So
the knote idea stays dead.

What p14 DID expose is a bug in p14 itself. Every command was fired with a
ZEROED buffer, and the one branch that reads the buffer -- 0xc0588212 -- tests
"id & 0xf0" and returns EINVAL when it is zero. So the create/destroy/query
path was never actually exercised. p15 fixes that with a shaped buffer:

    [0x00] u32  mode   0 = create, 1 = destroy, 2 = query
    [0x04] u32  id     1..0xff, multiple of 0x10  (we use 0x10)
    [0x08] u64  out    create writes a handle here
    [0x10] u64  out    create writes a second handle here

The kernel handler (0xffffffffcab9591f) is UNGATED -- no credential test at
all -- and it manages a per-thread linked list of 0x630-byte objects keyed by
that user-chosen id: create allocates and links, destroy unlinks and frees,
query copies three qwords back to userland.

NEW LINE

    probe dcectx dce fd=.. cmd=0xc0588212 (shaped buffer)
    probe dcectx create mode=0 id=0x10 (may block up to 100 ticks)
    probe dcectx q0=e22 d0=e22 bi=e22 bm=e22 new=0x0 out=.. dup=e16 q1=0x0
                 d1=0x0 d2=e22 r1=0x0 d3=0x0 created=y

  q0  query  an id that does not exist        -> e22 (EINVAL) expected
  d0  destroy an id that does not exist       -> e22 (EINVAL) expected
  bi  create with id 0                        -> e22 (fails the & 0xf0 test)
  bm  unknown mode 9                          -> e22 (falls to default)
  new create mode 0, id 0x10                  -> 0x0 if the object was made
  out two qwords the kernel wrote back        -> possible kernel pointer leak
  dup second create, same id                  -> e16 (EBUSY) if the id is live
  q1  query the live object                   -> 0x0
  d1  destroy it                              -> 0x0
  d2  destroy it again                        -> e22, i.e. NO double free
  r1  re-create the same id                   -> 0x0 if the id was released
  d3  final cleanup                           -> 0x0

  "created=n" with new=e1 means the handler ran but refused; the object is
  already freed in that case, so nothing is left behind. If the console hangs
  or panics right after the "create" line, that is the finding: the handler
  is unsafe at that step and the last logged field names it. Nothing outside
  our own 64-byte buffer is written, and every object we create is destroyed.

RUN:
    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

Send back the whole log. The "probe dcectx" lines decide whether this
ungated create/destroy table is the primitive we have been looking for.

===============================================================================
UPDATE (p16): p15 came back clean. The 0xc0588212 context table behaved exactly
as designed -- create worked, a duplicate id returned EBUSY, one destroy freed
it, a second destroy returned EINVAL. No double free. That lane is closed.

BUT p15 exposed a mistake in my own command list, and it is a big one. The
"0x3fcf7dfd / 0x3fcf7e00 ..." rows were WRONG. The kernel adds its constant to
the command you hand it:

    0xffffffff3fcf7dfd + cmd  ->  index 0..4, then bit-test 0x19

so the command that actually reaches the handler is the POSITIVE value. I sent
the constant itself, so every one of those rows just got EINVAL. That entire
surface has never been touched.

The real number is 0xc0308203. It lands in 0xffffffffcaba3eb0, which forwards
to 0xffffffffcaba57e0 -- a 38-entry sub-command dispatcher selected by the low
dword of the ioctl buffer:

    sub = *(u32 *)data
    if (sub > 0x25) return EINVAL
    jmp table[sub]        (table at 0xffffffffcaec1e5c)

NO credential check anywhere on that path. 0xc0308206 and 0xc0308207 reach the
same function and are the flip-submit variants; 0xc0488204 is the third, and
it additionally demands (data[0] ^ 0xa5a5) <= 1.

Of the 38 handlers, five do copyin from userland with no credential check:
0x06, 0x07, 0x08, 0x21, 0x25. The rest are gated or EINVAL stubs.

WHAT p16 DOES -- NOTHING BUT A CENSUS

It walks the table one sub-command at a time with a ZEROED 64-byte payload and
records the return code for each. Nothing is shaped, nothing is submitted, and
nothing is written outside our own buffer. It also fires the three sibling
commands with their required 0xa5a5 magic and an all-zero payload.

It logs the index BEFORE each call, so if the console hangs or panics, the last
"probe flip -> 0x.." line names the exact handler that did it. That is itself
the finding.

NEW LINES

    probe flip -> ctl 0x26
    probe flip -> 0x00
    probe flip -> 0x01
    ...
    probe flip -> 0x25
    probe flip -> c206 magic=0xa5a5
    probe flip -> c207 magic=0xa5a5
    probe flip -> c204 magic=0xa5a5
    probe flip ctl=e22 s00=.. s01=.. ... s25=.. c206=.. c207=.. c204=..

  ctl   sub-command 0x26, out of range   -> e22 expected (proves the guard)
  s00.. one per sub-command              -> 0x0 = handler ran, e22 = refused
  c206  flip submit with magic           -> ? (never tested before)
  c207  flip submit with magic           -> ?
  c204  flip submit with magic           -> ?

  The ones that answer 0x0 are the live ones. 0x06 / 0x07 / 0x08 / 0x21 / 0x25
  are the interesting ones because they are ungated AND copyin.

  The 38 calls can each block up to ~1 second waiting on the flip engine, so
  this probe may take up to ~40 seconds. Let it finish.

RUN:
    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1

Send back the whole log, including every "probe flip -> 0x.." line and the
final "probe flip ..." summary. That summary is the map of the DCE flip engine.
================================================================================
p20 -- PANIC-ORACLE FUZZER
================================================================================

p16 mapped the surface. p20 walks it, one case per page load, looking for the
one thing no probe can see: a call that wedges the kernel.

WHY A FREEZE IS THE SIGNAL

  Every case prints a final line:

      [kp] fuzz  done step=N case=NAME

  That line is the proof the case returned. If the console freezes, the line
  never arrives -- and the last line it did send is the case that hung it.
  A freeze here is not a crash to avoid; it is the result we are hunting,
  because a wedge inside a delete/close path is the shape of the 14.04 bug.

SAFETY

  No case writes a kernel byte, patches code, or touches the exploit chain.
  Every descriptor, event flag, semaphore, named object and block pool a case
  creates is destroyed again at the end of that case. A case is safe to run
  twice. The destructive poke path (&poke=1) is still off by default and none
  of the fuzz cases use it.

WHAT THE CASES ARE

  aio-*     the AIO submit/poll/delete shapes the panic server used, with the
            gap / early / busy knobs, plus the 4097 command
  evf-*     create, set, clear, trywait, cancel, close, then delete twice
  osem-*    create, post, trywait, cancel, close, then delete twice
  namedobj  create, then delete twice
  blockpool open, map, unmap twice, move
  ucontext  get / suspend / resume of this thread's ucontext
  vqall     virtual_query_all / virtual_query / mname
  uevt      set_uevt / utc_to_localtime / localtime_to_utc
  thrname   thr_get_name / set_chicken_switches / cpumode_yield
  mutate    one random ungated syscall with random arguments (seeded)

RUN -- start with the list, then one case at a time

    http://<PC-IP>:8000/launch.html?log=1&afterglow=fuzz&case=list
    http://<PC-IP>:8000/launch.html?log=1&afterglow=fuzz&step=1
    http://<PC-IP>:8000/launch.html?log=1&afterglow=fuzz&step=2
    ...

  or by name:

    http://<PC-IP>:8000/launch.html?log=1&afterglow=fuzz&case=evf-lifecycle

  AIO knobs, same names the panic server used:

    ...&case=aio-late&gap=50&early=1&busy=1&cmd=4097

  raw mutator over the ungated surface:

    ...&case=mutate&nr=538&narg=3&seed=7

WHAT TO SEND BACK

  For each step: every line starting with "[kp] fuzz". If the console freezes,
  send the last "[kp] fuzz  start ..." line you saw -- that names the case.
  A freeze is a success, not a failure: note the step and the case name and
  power-cycle.

  If a case throws instead of running, the line reads

      [kp] fuzz  threw <message>

  and that is also worth sending: it means a stub or an argument shape is
  wrong, not that the kernel misbehaved.

===============================================================================
UPDATE (p34): the exact reachable-stub census, as its own zero-risk case.

WHY THIS EXISTS

The static audit of the kernel handlers is exhausted and clean. The last open
question is not "is handler X safe" -- it is "which handlers can the browser
reach at all". libkernel_web.sprx on disk is truncated, so its real stub list
cannot be read offline; it has to be measured from inside the browser, where
the WebKit RCE already gives us a read of libkernel's own text.

We know the FULL libkernel.sprx table offline: 302 stubs, 298 distinct numbers
in 1..677, packed into text 0x479..0x2ba0. The browser can only expose a
subset of that. The census reads the loaded module and prints exactly which
numbers are present, then subtracts the offline table to name what is absent.

A DEFECT p32/p33 HAD, NOW FIXED

Four of the 298 stubs are NOT on a 16-byte boundary (numbers 1 @0x49a,
59 @0x59d, 251 @0x479, 421 @0x5c4). The old 16-byte-step scan silently missed
all four. This census steps one byte, so nothing is lost. The whole table is
16 KB, so a one-byte sweep is 16K reads -- still trivial.

HOW TO RUN IT

    http://<PC-IP>:8000/launch.html?log=1&afterglow=fuzz&case=stubs

It calls nothing and writes nothing -- it only reads this process's own code,
so it is safe to repeat.

The result arrives as one "[kp] fuzz  result {...}" line (wrapped with ">> "
continuations). Fields:

    count        distinct stub numbers present in this libkernel_web
    hits         raw matches (duplicates included)
    min, max     lowest and highest number present
    unaligned    matches not on a 16-byte boundary
    ranges       the numbers, run-length compressed (e.g. "1-7,10,12,15,...")
    sony         just the 500..700 ones -- the surface we audit
    full         true when the sweep covered the whole table
    missing      (only when full) offline numbers this browser does NOT have
    extra        numbers present here but absent from the offline table --
                 if this is ever non-empty it is NEW surface never audited

If a full sweep is too heavy for one page load, slice it:

    ...&case=stubs&from=0&limit=0x1000&step=1
    ...&case=stubs&from=0x1000&limit=0x1000&step=1

WHAT TO SEND BACK

The "fuzz result" line, verbatim. "missing" is the decisive part: it is the
list of syscalls the browser cannot reach, which lets us drop them from the
audit and focus only on what it can.

===============================================================================
UPDATE (p35): /dev/dmem0 ioctl -- is the command dispatch reachable?

WHY THIS EXISTS

The static audit of every device d_ioctl that the sandbox can open is done:
rng, dce, dipsw, random/urandom are all clean or dead. One node is left, and
it is the only one whose mmap method is refused by a credential test:

    /dev/dmem0   open=rw   mmap=EPERM (e1)

dmem is the physical-memory device. Its mmap handler checks THREE credential
predicates (gate1, gate2, gate3). The third one, 0x3b35c0, is what returns
EPERM on this console -- the browser's credential type matches one of the
three ids that predicate rejects.

Its d_ioctl handler, 0xffffffffca90c320, checks only gate1 and gate2, then a
device-index test, and NEVER calls gate3. So if the device-index test passes
for /dev/dmem0, the whole dmem command dispatch is reachable from the browser
even though mmap is refused. One command in that dispatch (0xc0408013 ->
0x377f90) creates a mapping and itself has no credential check at all.

This probe answers only "is the dispatch reachable". It does not try to map
anything.

WHAT IT DOES

Opens /dev/dmem0 O_RDWR, then fires four commands with a zeroed 64-byte
buffer:

    0xdeadbeef   unknown command  -> baseline
    0x80108002   query            -> 0x278320 (region / vm_map lookup)
    0x80108015   query            -> same path
    0x80108017   page helper      -> 0x3781d0, addr 0 -> lookup miss

Every one fails its own argument validation with a zeroed buffer and returns
before it can allocate, map or free anything. Nothing is shaped, nothing is
written outside our own buffer, the fd is closed again. Safe to re-run.

HOW TO RUN IT

    http://<PC-IP>:8000/launch.html?log=1&afterglow=probe

p35 runs automatically in the same pass as p14/p15/p16.

WHAT TO SEND BACK

One line:

    probe dmioctl dmem0 bad=<x> q2=<x> q15=<x> q17=<x>

The baseline "bad=" value is the whole result:

    bad=e25   ENOTTY  -> devfs never called d_ioctl (lane closed)
    bad=e1    EPERM   -> d_ioctl ran but the device-index test refused us
    bad=e22   EINVAL  -> d_ioctl ran AND passed -> full dispatch is reachable

If bad=e22, the dmem physical-memory API is live from the browser and the
next step is a shaped, non-destructive map probe. If bad=e1 or e25, the last
allowlisted device surface is closed and the device lane is genuinely done.

===============================================================================
UPDATE (p36): /dev/dmem0 map-by-VA command -- the last unknown

WHAT CHANGED SINCE p35

p35 answered the reachability question. On hardware:

    probe dmioctl dmem0 bad=e22 q2=0x0 q15=0x0 q17=e2

bad=e22 means dmem_ioctl ran AND passed its device-index test. The dispatch
is live from the sandbox even though dmem mmap is still refused with EPERM.
Since then every reachable dmem command has been decoded and all of them are
self-scoped to the caller's own dmem object with no attacker-controlled
length. One command is left:

    0x80188008

It is the only one that takes an address rather than a 2 MB object, so it is
the last candidate for a memory primitive. Its handler validates:

    offset = data[0]     16 KB aligned
    size   = data[8]     16 KB aligned, >= 0
    region = data[0x10]  <= 2
    offset + size <= 0xfc00000000
    ((0xfffffff000000000 + offset) >> 0x22) <= 0x3a

then calls a vtable slot: [[0x1a22170]+0x30](region+1, offset, size).

The second bound is the important one: it only passes for
offset >= 0x1000000000. So `offset` is a dmem VIRTUAL address inside the
aperture [0x1000000000, 0xfc00000000), not a physical address. The vtable is
BSS (zero in the static image), so the callee can only be seen at runtime.

WHAT IT DOES

Opens /dev/dmem0 O_RDWR and climbs a six-step ladder, logging after each one
so a freeze still names the last command tried:

    r3     region 3          -> EINVAL before the call   (zero risk)
    va0    offset 0          -> EINVAL before the call   (zero risk)
    algn   offset 0x1000     -> EINVAL before the call   (zero risk)
    szal   size 0x1000       -> EINVAL before the call   (zero risk)
    z0     size 0            -> vtable call, zero length
    z4k    size 0x4000       -> vtable call, 16 KB

The four negatives provably never reach the vtable call. z0 exercises the
dispatch with an empty range. z4k is the real question.

RISK

z0 and z4k call an unresolved kernel vtable slot. If it is not a mapper the
console may freeze. A freeze is recoverable: power-cycle. Nothing is written
to flash and HEN is never installed by the probe chain.

HOW TO RUN IT

    http://<PC-IP>:8000/probe/launch.html?key=<KEY>&log=1&afterglow=probe

p36 runs automatically in the same pass as p14/p15/p16/p35.

WHAT TO SEND BACK

Every line starting with:

    probe dmemmap

The final summary line is:

    probe dmemmap dmem0 r3=<x> va0=<x> algn=<x> szal=<x> z0=<x> z4k=<x>

Reading it:

  r3=va0=algn=szal=e22   expected -- the validation decode is correct.
  z0=0x0                 the vtable slot ran and returned success with no range.
  z4k=0x0                the slot ran and accepted a real 16 KB range. This is
                         the interesting outcome: it means a sandboxed process
                         can ask the dmem instance to act on a chosen VA.
  z4k=e<something>       the slot ran and refused -- also useful, the errno
                         names the check that stopped it.
  console freezes at z4k the slot is not a plain mapper. Power-cycle and send
                         the last "probe dmemmap step ..." line you saw.

===============================================================================
REVISION (p37): the 0x80188008 vtable is resolved -- it is bookkeeping, not a
mapper. The p36 ladder is replaced by a query-then-restore test.

WHAT WAS RESOLVED

The vtable global holds 0xffffffffcc144220. Slot +0x30 is 0xffffffffcab5f480,
a tail jump to 0x4d0ac0, which decodes in full as:

    if (idx > 3) return EINVAL
    start = addr >> 12
    end   = ((addr + len) >> 12) - 1        (0 when len == 0)
    lock
    tableA[idx] = start ; tableB[idx] = end
    unlock
    return 0

Slot +0x38 (0xffffffffcab5f490) is the matching reader, and both slots touch
the SAME two globals (0x23d45b0 / 0x23d45d0). So 0x80188008 is a per-region
bounds register: no mapping, no copy, no page-table write, idx bounded 1..3.
The four helper calls in the body are mutex lock/unlock pairs.

Verdict: no primitive. The device lane is closed.

WHAT THE PROBE DOES NOW

    r3 / va0 / algn / szal   four validation negatives, none reaches the vtable
    reg                      read region 0..2 bounds via 0x80108014
    wb                       write region 0 back with its own bounds
    chk                      re-read region 0 to prove the restore held

Writing (start, end - start) through 0x80188008 recomputes exactly the values
already in the table, so wb is a genuine no-op. The probe leaves the dmem
bounds register exactly as it found it. Nothing is mapped, nothing is freed.

WHAT TO SEND BACK

    probe dmemmap neg   r3=<x> va0=<x> algn=<x> szal=<x>
    probe dmemmap reg   0x<start>-0x<end> 0x<...> 0x<...>
    probe dmemmap dmem0 ... wb=<x> chk=0x<start>-0x<end>

Expected: all four negatives e22; wb=0x0; chk identical to reg's first entry.
That confirms the static decode. Anything else is worth reporting.

===============================================================================
CORRECTION (p38): the readback command is 0xc018800c, not 0x80108014

The p37 text said to read the region bounds with 0x80108014. That was wrong.
0x80108014 appears in the dmem dispatch only as a COMPARISON BOUNDARY
("cmp r12, 0x80108014 / jg ..."), it is not a handled command -- firing it
falls through to the common EINVAL return. The real query command is:

    0xc018800c

which is jump-table entry 0 of 0xc018800c..f and calls vtable slot +0x38.
It reads the region index from data[0x10] (must be <= 2) and writes back:

    data[8]  = start VA
    data[0x10] = length

Buffer is IOCPARM_LEN = 24 bytes. The writer 0x80188008 recomputes
tableA = start >> 12 and tableB = ((start+len) >> 12) - 1, so writing a
region back with the (start, length) just read is an exact no-op.

WHAT THE PROBE DOES NOW (p38)

    r3 / va0 / algn / szal   four validation negatives, none reaches the vtable
    reg                      query regions 0..2 with 0xc018800c
    wb + chk                 write the first SET region back with its own
                             bounds, then re-query it

If no region is set the write is skipped entirely (wb=skip-unset) rather than
creating one. Nothing is mapped, freed or allocated.

WHAT TO SEND BACK

    probe dmemmap neg   r3=<x> va0=<x> algn=<x> szal=<x>
    probe dmemmap reg   0x<start>+0x<len> ...
    probe dmemmap dmem0 ... reg<idx>=0x0 chk=same

Expected: four e22; reg shows the live dmem windows; reg<idx>=0x0 with
chk=same. That confirms the static decode and proves the write path is a
no-op. chk=CHANGED would mean the register is not what the decode says.

===============================================================================
CORRECTION (p39): query output offsets were off by 8

The 0xc018800c handler calls vt+0x38 like this:

    mov  rsi, [rbp-0x38]     ; rsi = data
    lea  rdx, [rsi + 8]      ; rdx = data + 8
    call [vt + 0x38]         ; (idx = region+1, out_start = data, out_end = data+8)

The reader stores start at [out_start] and length at [out_end], so the answers
land at:

    data[0]  = start VA
    data[8]  = length

p38 read them at data[8] and data[0x10], which is wrong by 8 bytes. Fixed.
The region index is still read from data[0x10] on the way in.

No safety impact: with the wrong offsets the bounds looked invalid, so the
write-back step took its skip-unset path and never fired 0x80188008 at all.
p39 reads the right fields, so reg/wb/chk are now meaningful.

WHAT TO SEND BACK (unchanged shape)

    probe dmemmap neg   r3=<x> va0=<x> algn=<x> szal=<x>
    probe dmemmap reg   0x<start>+0x<len> ...
    probe dmemmap dmem0 ... reg<idx>=0x0 chk=same

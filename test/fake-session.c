// Copyright 2026 Yossi Elkrief (MaTriXy)
// SPDX-License-Identifier: Apache-2.0
/* Test helper: stands in for programs whose real versions need a server to talk to.
 *
 * The fixture builds it twice: as "ssh" and as "tmux", so Rex reports it the way it reports
 * the real ones. It never connects anywhere. What it does is chosen by the environment:
 *
 *   (default)      an ssh client inside a session: puts the terminal in raw mode, shows the
 *                  text in $FAKE_PROMPT as if the far side had printed it, and reports a hash
 *                  of what it receives. With $FAKE_RETRY it rejects the first answer once,
 *                  the way sudo does.
 *   FAKE_HIDDEN=1  an ssh client asking a question of its own: opens /dev/tty, turns echo
 *                  off, shows $FAKE_PROMPT there and reads one line, the way ssh reads a
 *                  password or a passphrase.
 *   FAKE_IDLE=1    an ssh client that is not asking anything (the one that carries a
 *                  connection through a jump host): waits, and never touches the terminal.
 *   FAKE_STATUS=1  a terminal multiplexer: like the default, with a status line under the
 *                  prompt. Its clock moves on one minute each time Ctrl-T arrives. */
#include <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

static int minute = 7;

static void status_line(void) {
  printf("\r[0] 0:bash*                         \"prod-db\" 21:%02d 10-Dec-26", minute);
  fflush(stdout);
}

static int read_line(int fd, char *buf, int max, int with_status) {
  int n = 0;
  for (;;) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    struct timeval tv = { 25, 0 };
    if (select(fd + 1, &fds, NULL, NULL, &tv) <= 0) return -1; /* nobody typed: give up */
    char ch;
    if (read(fd, &ch, 1) != 1) return -1;
    if (ch == 3) return -1; /* Ctrl-C */
    if (ch == 20 && with_status) { /* Ctrl-T: a minute passes */
      minute++;
      status_line();
      continue;
    }
    if (ch == '\r' || ch == '\n') break;
    if (n < max - 1) buf[n++] = ch;
  }
  buf[n] = 0;
  return n;
}

static void report(const char *label, const char *buf, int n) {
  unsigned char d[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(buf, (CC_LONG)n, d);
  printf("\r\n%s len=%d sha=", label, n);
  for (int i = 0; i < 8; i++) printf("%02x", d[i]);
  printf("\r\n");
  fflush(stdout);
}

int main(void) {
  const char *prompt = getenv("FAKE_PROMPT");
  if (!prompt) prompt = "Password: ";
  char buf[2048];

  if (getenv("FAKE_IDLE")) {
    sleep(25);
    return 0;
  }

  if (getenv("FAKE_HIDDEN")) {
    int tty = open("/dev/tty", O_RDWR);
    if (tty < 0) return 2;
    struct termios old, quiet;
    if (tcgetattr(tty, &old) != 0) return 2;
    quiet = old;
    quiet.c_lflag &= ~(tcflag_t)(ECHO | ECHOE | ECHOK | ECHONL);
    tcsetattr(tty, TCSAFLUSH, &quiet);
    (void)!write(tty, "\r", 1);
    (void)!write(tty, prompt, strlen(prompt));
    int n = read_line(tty, buf, sizeof buf, 0);
    tcsetattr(tty, TCSAFLUSH, &old);
    close(tty);
    if (n >= 0) {
      unsigned char d[CC_SHA256_DIGEST_LENGTH];
      CC_SHA256(buf, (CC_LONG)n, d);
      printf("\nGOT len=%d sha=", n);
      for (int i = 0; i < 8; i++) printf("%02x", d[i]);
      printf("\n");
      fflush(stdout);
    }
    return n >= 0 ? 0 : 1;
  }

  int with_status = getenv("FAKE_STATUS") != NULL;
  struct termios old, raw;
  if (tcgetattr(0, &old) != 0) return 2;
  raw = old;
  cfmakeraw(&raw);
  tcsetattr(0, TCSADRAIN, &raw);

  fputs(prompt, stdout);
  if (with_status) {
    fputs("\r\n", stdout);
    status_line();
  }
  fflush(stdout);
  int n = read_line(0, buf, sizeof buf, with_status);
  if (n >= 0 && getenv("FAKE_RETRY")) {
    report("FIRST", buf, n);
    fputs("Sorry, try again.\r\n", stdout);
    fputs(prompt, stdout);
    fflush(stdout);
    n = read_line(0, buf, sizeof buf, with_status);
  }
  if (n >= 0) report("GOT", buf, n);
  fflush(stdout);
  tcsetattr(0, TCSADRAIN, &old);
  return n >= 0 ? 0 : 1;
}

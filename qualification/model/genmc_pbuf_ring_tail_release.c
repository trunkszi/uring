#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>

static int address, length;
static atomic_int tail;

static void* application(void* arg) {
  (void)arg;
  address = 1;
  length = 4096;
  atomic_store_explicit(&tail, 1, memory_order_release);
  return NULL;
}

static void* kernel(void* arg) {
  (void)arg;
  if (atomic_load_explicit(&tail, memory_order_acquire)) assert(address == 1 && length == 4096);
  return NULL;
}

int main(void) {
  pthread_t thread;
  pthread_create(&thread, NULL, kernel, NULL);
  application(NULL);
  pthread_join(thread, NULL);

  return 0;
}

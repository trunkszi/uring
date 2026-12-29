#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>

static int cqe = 1;
static atomic_int head;

static void* application(void* arg) {
  (void)arg;
  assert(cqe == 1);
  atomic_store_explicit(&head, 1, memory_order_release);
  return NULL;
}

static void* kernel(void* arg) {
  (void)arg;
  if (atomic_load_explicit(&head, memory_order_acquire)) cqe = 2;
  return NULL;
}

int main(void) {
  pthread_t thread;
  pthread_create(&thread, NULL, kernel, NULL);
  application(NULL);
  pthread_join(thread, NULL);

  return 0;
}

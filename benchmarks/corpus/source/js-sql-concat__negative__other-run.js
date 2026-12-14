export function schedule(worker, label) {
  return worker.run("resize " + label);
}

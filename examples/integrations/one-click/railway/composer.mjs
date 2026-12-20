// Print the Railway dashboard inputs without connecting to a project or resolving secrets.
import { createRailwayContext, project } from "railway/iac";
import config from "./railway.ts";

const spec = await config(createRailwayContext(), project);
const services = spec.resources.filter(r => r.type === "service");
const requested = process.argv[2];
if (requested && !services.some(s => s.name === requested)) {
  throw new Error("Expected a service name from the template");
}

for (const service of services) {
  if (!requested) {
    console.log(service.name, JSON.stringify({
      image: service.source.image,
      ...service.deploy,
      publicHttpPort: service.variables.PORT?.value,
      mounts: Object.values(service.volumeAttachments ?? {}).map(v => v.mountPath),
    }, null, 2));
  } else if (requested === service.name) {
    const variables = {};
    for (const [key, input] of Object.entries(service.variables)) {
      if (input.type === "reference") variables[key] = String(input);
      else if (input.type === "literal") variables[key] = input.value;
      else if (input.type === "raw") variables[key] = input.value.generator ?? "";
      else throw new Error("Unsupported template input " + key);
    }
    console.log(JSON.stringify(variables, null, 2));
  }
}

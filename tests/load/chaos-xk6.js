import dpop from 'k6/x/dpop';
import { setSigner } from './sentinel-sre-core.js';
import run, { options } from './chaos-load-test.js';

setSigner((method, url, jwkJson, opts) => dpop.sign(method, url, jwkJson, opts));

export { connect } from './chaos-load-test.js';
export { options };
export default run;

import dpop from 'k6/x/dpop';
import run, { options, setTransfer } from './chaos-load-test.js';

setTransfer((...args) => dpop.transfer(...args));

export { connect } from './chaos-load-test.js';
export { options };
export default run;
